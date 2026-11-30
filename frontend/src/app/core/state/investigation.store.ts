import { Injectable, computed, inject, signal } from '@angular/core';
import type {
  AttackPathResponse, EntityDetailResponse, EntityType, GraphResponse, InvestigationResponse, RiskLevel, SecurityEvent,
} from '../models/graph.types';
import { ApiService } from '../services/api.service';

export type Tab = 'details' | 'path' | 'ai';
export type FlowKey = 'search' | 'select' | 'path' | 'ai';
export interface AiState {
  status: 'loading' | 'done' | 'error';
  stage: number;
  result?: InvestigationResponse;
  error?: string;
}

export const AI_STAGES = [
  'Collect related entities and events',
  'Build evidence pack (IDs only)',
  'Ask Claude for structured JSON',
  'Validate schema and evidence IDs',
];

const reduceMotion = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

/**
 * All UI state in one place. Components read signals and call methods; they never call the API directly
 * except through this store. Ported from the prototype's state object S and its action functions.
 */
@Injectable({ providedIn: 'root' })
export class InvestigationStore {
  private api = inject(ApiService);

  // Focus and selection
  readonly focusId = signal('ip-001');
  readonly selectedId = signal<string | null>(null);
  readonly activeId = computed(() => this.selectedId() ?? this.focusId());

  // Graph
  readonly scope = signal<'2hop' | 'full'>('2hop');
  readonly graph = signal<GraphResponse | null>(null);
  readonly graphLoading = signal(false);
  readonly hiddenTypes = signal<ReadonlySet<EntityType>>(new Set());
  readonly hiddenLevels = signal<ReadonlySet<RiskLevel>>(new Set());
  readonly showAllLabels = signal(false);

  // Details, path, AI
  readonly detail = signal<EntityDetailResponse | null>(null);
  readonly path = signal<AttackPathResponse | null>(null);
  readonly pathPreview = signal<AttackPathResponse | null>(null);
  readonly litSteps = signal(0);
  readonly tab = signal<Tab>('details');
  readonly ai = signal<Record<string, AiState>>({});

  // Chrome
  readonly flow = signal<Record<FlowKey, boolean>>({ search: false, select: false, path: false, ai: false });
  readonly status = signal<{ text: string; busy: boolean }>({ text: 'Ready', busy: false });
  readonly error = signal<string | null>(null);
  readonly flashEventId = signal<string | null>(null);
  readonly timelineOpen = signal(true);
  readonly scenarios = signal<{ id: string; label: string }[]>([]);

  // Derived
  readonly relevantEvidence = computed<Set<string> | null>(() => {
    const p = this.path();
    if (p) return new Set(p.steps.map(s => s.relationship.evidenceId));
    const d = this.detail();
    return d ? new Set(d.events.map(e => e.id)) : null;
  });
  readonly suspiciousEvidence = computed(() =>
    new Set((this.graph()?.edges ?? []).filter(e => e.data.suspicious).map(e => e.data.evidenceId)));
  readonly timelineEvents = computed<SecurityEvent[]>(() => this.graph()?.events ?? []);

  private seq = 0;
  private aiTimers = new Map<string, ReturnType<typeof setInterval>>();
  private litTimers: ReturnType<typeof setTimeout>[] = [];

  constructor() {
    this.api.demo().subscribe({
      next: d => { this.scenarios.set(d.scenarios); this.loadFocus(d.defaultFocusId); },
      error: () => this.reportBackendDown(),
    });
  }

  /** Re-centre the graph on an entity: the search and demo-scenario action. */
  loadFocus(id: string) {
    this.focusId.set(id);
    this.selectedId.set(id);
    this.path.set(null);
    this.pathPreview.set(null);
    this.litSteps.set(0);
    this.tab.set('details');
    this.error.set(null);
    this.flow.update(f => ({ ...f, search: true }));
    this.scope.set('2hop'); // a new focus always starts from its 2-hop neighbourhood
    this.fetchGraph();
    this.loadDetail();
  }

  setScope(scope: '2hop' | 'full') {
    if (this.scope() === scope) return;
    this.scope.set(scope);
    this.fetchGraph();
  }

  /** Click a node. Keeps the attack path when the node is on it. */
  select(id: string) {
    this.flow.update(f => ({ ...f, select: true }));
    const p = this.path();
    if (p && p.sequence.some(n => n.id === id)) {
      this.selectedId.set(id);
      this.loadDetail();
      return;
    }
    this.path.set(null);
    this.litSteps.set(0);
    if (this.tab() !== 'ai') this.tab.set('details');
    const inGraph = (this.graph()?.nodes ?? []).some(n => n.data.id === id);
    if (!inGraph) { this.loadFocus(id); return; }
    this.selectedId.set(id);
    this.loadDetail();
  }

  /** Click the background: clears selection and path. */
  clearSelection() {
    this.path.set(null);
    this.litSteps.set(0);
    this.selectedId.set(null);
    this.loadDetail();
  }

  toggleType(t: EntityType) {
    const next = new Set(this.hiddenTypes());
    next.has(t) ? next.delete(t) : next.add(t);
    this.hiddenTypes.set(next);
  }

  toggleLevel(l: RiskLevel) {
    const next = new Set(this.hiddenLevels());
    next.has(l) ? next.delete(l) : next.add(l);
    this.hiddenLevels.set(next);
  }

  showPath() {
    const id = this.activeId();
    this.tab.set('path');
    this.api.attackPath(id).subscribe({
      next: p => {
        if (this.activeId() !== id) return;
        this.pathPreview.set(p);
        if (!p.found) { this.path.set(null); this.litSteps.set(0); return; }
        this.path.set(p);
        this.flow.update(f => ({ ...f, path: true }));
        const visible = new Set((this.graph()?.nodes ?? []).map(n => n.data.id));
        if (this.scope() === '2hop' && p.sequence.some(n => !visible.has(n.id))) {
          this.setScope('full');
        }
        this.animateLit(p.steps.length);
      },
      error: () => this.reportBackendDown(),
    });
  }

  clearPath() {
    this.path.set(null);
    this.litSteps.set(0);
    this.clearLitTimers();
    this.refreshPreview();
  }

  setTab(t: Tab) {
    this.tab.set(t);
    if (t === 'path') this.refreshPreview();
  }

  runAi(id: string = this.activeId()) {
    this.tab.set('ai');
    this.ai.update(m => ({ ...m, [id]: { status: 'loading', stage: 0 } }));
    this.status.set({ text: 'AI investigating…', busy: true });
    const timer = setInterval(() => {
      this.ai.update(m => {
        const s = m[id];
        if (!s || s.status !== 'loading') return m;
        return { ...m, [id]: { ...s, stage: Math.min(s.stage + 1, AI_STAGES.length - 1) } };
      });
    }, 600);
    this.aiTimers.set(id, timer);

    this.api.investigate(id).subscribe({
      next: r => {
        this.stopAiTimer(id);
        this.ai.update(m => ({ ...m, [id]: { status: 'done', stage: AI_STAGES.length, result: r } }));
        this.flow.update(f => ({ ...f, ai: true }));
        this.status.set({
          text: r.meta.source === 'live' ? 'Investigation ready' : 'Offline sample ready',
          busy: false,
        });
      },
      error: () => {
        this.stopAiTimer(id);
        this.ai.update(m => ({
          ...m,
          [id]: { status: 'error', stage: 0, error: 'Investigation failed. Check that the backend is running.' },
        }));
        this.status.set({ text: 'Investigation failed', busy: false });
      },
    });
  }

  flashEvent(id: string | null) {
    this.flashEventId.set(id);
  }

  toggleLabels() { this.showAllLabels.update(v => !v); }
  toggleTimeline() { this.timelineOpen.update(v => !v); }

  noMatch(query: string) {
    this.error.set(`No entity matches “${query}”. Try 185.220.101.45, FINANCE-LAPTOP-01, ALERT-2026-001 or a SHA256 prefix like 9f2c1d.`);
    this.status.set({ text: 'No match', busy: false });
  }

  // ---- internals ----

  private fetchGraph() {
    const token = ++this.seq;
    this.graphLoading.set(true);
    this.status.set({ text: 'Loading graph…', busy: true });
    this.api.graph(this.focusId(), this.scope()).subscribe({
      next: g => {
        if (token !== this.seq) return;
        this.graph.set(g);
        this.graphLoading.set(false);
        this.status.set({ text: `Graph loaded · ${g.nodes.length} entities`, busy: false });
        this.refreshPreview();
      },
      error: () => {
        if (token !== this.seq) return;
        this.graph.set(null);
        this.graphLoading.set(false);
        this.reportBackendDown();
      },
    });
  }

  private loadDetail() {
    const id = this.activeId();
    this.api.entity(id).subscribe({
      next: d => {
        if (this.activeId() !== id) return;
        this.detail.set(d);
        this.refreshPreview();
      },
      error: () => {
        if (this.activeId() === id) this.detail.set(null);
      },
    });
  }

  private refreshPreview() {
    if (this.tab() !== 'path' || this.path()) return;
    const id = this.activeId();
    this.api.attackPath(id).subscribe(p => {
      if (this.activeId() === id && !this.path()) this.pathPreview.set(p);
    });
  }

  /** Light up path steps one by one, in step with the graph pulses. */
  private animateLit(total: number) {
    this.clearLitTimers();
    if (reduceMotion()) { this.litSteps.set(total); return; }
    this.litTimers.push(setTimeout(() => {
      for (let i = 1; i <= total; i++) {
        this.litTimers.push(setTimeout(() => this.litSteps.set(i), (i - 1) * 170));
      }
    }, 450));
  }

  private clearLitTimers() {
    this.litTimers.forEach(clearTimeout);
    this.litTimers = [];
  }

  private stopAiTimer(id: string) {
    clearInterval(this.aiTimers.get(id));
    this.aiTimers.delete(id);
  }

  reportBackendDown() {
    this.status.set({ text: 'Backend unreachable', busy: false });
    this.error.set('Backend unreachable. Start it with: cd backend && npm run dev');
  }
}
