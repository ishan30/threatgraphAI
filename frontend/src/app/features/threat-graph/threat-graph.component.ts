import {
  Component, DestroyRef, ElementRef, afterNextRender, computed, effect, inject, signal, untracked, viewChild,
} from '@angular/core';
import cytoscape, { type Core, type ElementDefinition, type EventObject, type NodeSingular } from 'cytoscape';
import cytoscapeFcose from 'cytoscape-fcose';
import type { EntityType, GraphNodeData, RiskLevel } from '../../core/models/graph.types';
import { InvestigationStore } from '../../core/state/investigation.store';
import { IconComponent } from '../../core/ui/icon.component';
import {
  LEVEL_LABEL, LEVEL_VAR, TYPE_META, formatTs, iconDataUri, isMono, rgbaOf, resolveCssVar,
} from '../../core/ui/format';

cytoscape.use(cytoscapeFcose);

interface Tip { label: string; type: EntityType; score: number; level: RiskLevel; first: string; last: string; x: number; y: number }

/** Threat graph canvas. Ported from the prototype's cytoscape code; state comes from the store. */
@Component({
  selector: 'app-threat-graph',
  imports: [IconComponent],
  styles: [':host{display:contents}'],
  template: `
  <div class="toolbar">
    <span class="scope">
      Around
      <button class="fp link" (click)="store.select(store.focusId())">{{ focusLabel() }}</button>
      <span class="seg" role="group" aria-label="Graph scope">
        <button [class.on]="store.scope() === '2hop'" (click)="store.setScope('2hop')">2 hops</button>
        <button [class.on]="store.scope() === 'full'" (click)="store.setScope('full')">All connected</button>
      </span>
      {{ visibleNodes().length }} shown
    </span>
    <span class="sep"></span>
    @for (t of typeKeys; track t) {
      @if (countType(t) || store.hiddenTypes().has(t)) {
      <button class="chip"
        [class.off]="store.hiddenTypes().has(t)"
        [disabled]="!countType(t) && !store.hiddenTypes().has(t)"
        (click)="store.toggleType(t)">
        <app-icon [type]="t" /> {{ TYPE_META[t].name }} <span class="n">{{ countType(t) }}</span>
      </button>
      }
    }
    <span class="sep"></span>
    @for (l of levelKeys; track l) {
      <button class="chip"
        [class.off]="store.hiddenLevels().has(l)"
        [disabled]="!countLevel(l) && !store.hiddenLevels().has(l)"
        (click)="store.toggleLevel(l)">
        <span class="dot" [style.background]="'var(' + LEVEL_VAR[l] + ')'"></span>
        {{ LEVEL_LABEL[l] }} <span class="n">{{ countLevel(l) }}</span>
      </button>
    }
  </div>

  <div id="cy" #canvas>
    <div class="pathbtn">
      @if (store.path()) {
        <button class="btn ai" (click)="store.clearPath()">Clear attack path</button>
      } @else {
        <button class="btn primary" (click)="store.showPath()">Highlight attack path</button>
      }
      <button class="btn" (click)="store.toggleLabels()" [attr.aria-pressed]="store.showAllLabels()">
        {{ store.showAllLabels() ? 'Hide extra edge labels' : 'Show all edge labels' }}
      </button>
    </div>

    <div class="ctrl">
      <button class="btn" (click)="zoom(1.2)" aria-label="Zoom in">+</button>
      <button class="btn" (click)="zoom(1 / 1.2)" aria-label="Zoom out">−</button>
      <button class="btn" (click)="fit()" aria-label="Fit graph" title="Fit to screen">⤢</button>
    </div>

    @if (overlay(); as o) {
      <div class="overlay" role="status">
        <div>
          @if (o.spinner) { <div class="spinner"></div> }
          <h3>{{ o.title }}</h3>
          <p>{{ o.text }}</p>
        </div>
      </div>
    }

    @if (tip(); as t) {
      <div class="tip" [style.left.px]="t.x" [style.top.px]="t.y">
        <div class="tk"><app-icon [type]="t.type" />{{ TYPE_META[t.type].name }}</div>
        <b [class.mono]="isMono(t.type)">{{ t.label }}</b>
        <div class="tr"><span [style.color]="'var(' + LEVEL_VAR[t.level] + ')'">{{ t.score }} · {{ LEVEL_LABEL[t.level] }}</span></div>
        <div class="tt">{{ t.first }} → {{ t.last }}</div>
      </div>
    }

    <div class="legend">
      <span><i class="sz"></i>Size = risk score</span>
      <span><i class="gl"></i>Glow = high / critical</span>
      <span><i class="ln sus"></i>Suspicious</span>
      <span><i class="ln rt"></i>Routine</span>
      <span><i class="ln ap"></i>Attack path</span>
    </div>
  </div>`,
})
export class ThreatGraphComponent {
  readonly store = inject(InvestigationStore);
  private canvas = viewChild.required<ElementRef<HTMLElement>>('canvas');
  private cy: Core | null = null;
  private raf = 0;
  private dash = 0;
  private destroyRef = inject(DestroyRef);

  readonly TYPE_META = TYPE_META;
  readonly LEVEL_LABEL = LEVEL_LABEL;
  readonly LEVEL_VAR = LEVEL_VAR;
  readonly isMono = isMono;
  readonly typeKeys = Object.keys(TYPE_META) as EntityType[];
  readonly levelKeys: RiskLevel[] = ['low', 'medium', 'high', 'critical'];
  readonly tip = signal<Tip | null>(null);

  readonly nodes = computed<GraphNodeData[]>(() => this.store.graph()?.nodes.map(n => n.data) ?? []);
  readonly focusLabel = computed(() => this.nodes().find(n => n.id === this.store.focusId())?.label ?? this.store.focusId());
  readonly visibleNodes = computed(() => this.nodes().filter(n =>
    !this.store.hiddenTypes().has(n.type) && !this.store.hiddenLevels().has(n.riskLevel)));

  readonly overlay = computed<{ spinner: boolean; title: string; text: string } | null>(() => {
    if (this.store.graphLoading()) return { spinner: true, title: 'Loading', text: 'Building relationship graph from the synthetic dataset…' };
    if (this.store.error()) return { spinner: false, title: 'Nothing matched', text: this.store.error()! };
    if (this.store.graph() && this.visibleNodes().length === 0) {
      return { spinner: false, title: 'Nothing to show', text: 'Every entity in view is hidden by the current filters. Turn a type or risk level back on.' };
    }
    return null;
  });

  constructor() {
    effect(() => {
      this.store.graph();
      this.store.hiddenTypes();
      this.store.hiddenLevels();
      untracked(() => this.cy && this.rebuild());
    });
    effect(() => {
      this.store.selectedId();
      this.store.path();
      this.store.showAllLabels();
      untracked(() => this.cy && this.paint());
    });
    effect(() => {
      const i = this.store.litSteps();
      untracked(() => this.pulseStep(i));
    });
    effect(() => {
      const id = this.store.flashEventId();
      untracked(() => this.flash(id));
    });
    effect(() => {
      this.store.timelineOpen();
      untracked(() => setTimeout(() => this.cy?.resize(), 60));
    });
    afterNextRender(() => this.init());
    this.destroyRef.onDestroy(() => {
      cancelAnimationFrame(this.raf);
      this.cy?.destroy();
    });
  }

  countType(t: EntityType) { return this.nodes().filter(n => n.type === t).length; }
  countLevel(l: RiskLevel) { return this.nodes().filter(n => n.riskLevel === l).length; }

  zoom(factor: number) {
    if (!this.cy) return;
    this.cy.zoom({ level: this.cy.zoom() * factor, renderedPosition: { x: this.cy.width() / 2, y: this.cy.height() / 2 } });
  }

  fit() {
    this.cy?.animate({ fit: { eles: this.cy.elements(':visible'), padding: 50 }, duration: 300 });
  }

  // ---- setup ----

  private init() {
    this.cy = cytoscape({
      container: this.canvas().nativeElement,
      minZoom: 0.3, maxZoom: 2.5, wheelSensitivity: 0.25,
    });
    this.applyStyle();
    // Cytoscape measures its container once; re-measure whenever the canvas changes size.
    new ResizeObserver(() => this.cy?.resize()).observe(this.canvas().nativeElement);
    this.cy.on('tap', 'node', e => this.store.select(e.target.id()));
    this.cy.on('tap', 'edge', e => this.store.flashEvent(e.target.data('evidenceId')));
    this.cy.on('tap', e => { if (e.target === this.cy) this.store.clearSelection(); });
    this.cy.on('mouseover', 'node', (e: EventObject) => this.showTip(e.target as NodeSingular));
    this.cy.on('mouseout', 'node', (e: EventObject) => { (e.target as NodeSingular).removeClass('hover'); this.tip.set(null); });
    this.cy.on('pan zoom', () => this.tip.set(null));

    matchMedia('(prefers-color-scheme: dark)').addEventListener?.('change', () => this.applyStyle());
    new MutationObserver(() => this.applyStyle()).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });

    this.rebuild();
    this.paint();
    if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
      const tick = () => {
        const on = this.cy?.edges('.onpath');
        if (on && on.length) {
          this.dash = (this.dash - 0.6) % 160;
          on.style('line-dash-offset', this.dash);
        }
        this.raf = requestAnimationFrame(tick);
      };
      this.raf = requestAnimationFrame(tick);
    }
  }

  private applyStyle() {
    if (!this.cy) return;
    const c = {
      bg: resolveCssVar('--bg'), panel: resolveCssVar('--panel'), ink: resolveCssVar('--ink'), ink2: resolveCssVar('--ink2'),
      acc: resolveCssVar('--accent'), mark: resolveCssVar('--pop'),
      low: resolveCssVar('--low'), medium: resolveCssVar('--med'), high: resolveCssVar('--high'), critical: resolveCssVar('--crit'),
    };
    const st: any[] = [
      { selector: 'node', style: {
        'background-color': c.panel, 'background-opacity': 0.16, 'border-width': 2,
        width: 'mapData(riskScore, 0, 100, 34, 62)', height: 'mapData(riskScore, 0, 100, 34, 62)',
        label: 'data(label)', 'font-family': 'JetBrains Mono, monospace', 'font-size': 10, 'font-weight': 500,
        color: c.ink, 'text-valign': 'bottom', 'text-margin-y': 8,
        'text-background-color': '#121212', 'text-background-opacity': 0.92, 'text-background-shape': 'round-rectangle',
        'text-background-padding': 4, 'text-border-width': 1, 'text-border-color': '#2a2a2a', 'text-border-opacity': 1,
        'background-width': '48%', 'background-height': '48%',
        'transition-property': 'opacity, border-width, underlay-opacity', 'transition-duration': 220,
      } },
      { selector: 'node[type = "endpoint"], node[type = "process"], node[type = "alert"], node[type = "domain"]', style: {
        'font-family': 'Manrope, sans-serif', 'font-weight': 700, 'font-size': 11 } },
      { selector: 'node[type = "endpoint"]', style: { width: 'mapData(riskScore, 0, 100, 46, 74)' } },
      { selector: 'edge', style: {
        width: 1, 'line-color': '#2c2c2c', 'target-arrow-color': '#3a3a3a', 'target-arrow-shape': 'triangle-backcurve',
        'arrow-scale': 0.9, 'curve-style': 'bezier', 'control-point-step-size': 36,
        'font-family': 'Manrope, sans-serif', 'font-weight': 600, 'font-size': 9, color: c.ink2,
        'text-rotation': 'autorotate', 'text-background-color': c.bg, 'text-background-opacity': 1,
        'text-background-padding': 3, 'text-background-shape': 'round-rectangle',
        'transition-property': 'opacity, line-color, width', 'transition-duration': 220,
      } },
      { selector: 'edge[susp = 1]', style: { 'line-color': rgbaOf(c.critical, 0.5), 'target-arrow-color': rgbaOf(c.critical, 0.75), width: 1.8 } },
      { selector: 'edge[susp = 0]', style: { 'line-style': 'dashed', 'line-dash-pattern': [3, 5] } },
      { selector: 'edge.lbl', style: { label: 'data(label)' } },
      { selector: '.faded', style: { opacity: 0.1 } },
      { selector: 'edge.near', style: { 'line-color': c.acc, 'target-arrow-color': c.acc, width: 2.2, label: 'data(label)', color: c.ink } },
      { selector: 'edge.onpath', style: {
        'line-color': c.mark, 'target-arrow-color': c.mark, width: 3, label: 'data(label)', color: c.ink,
        'line-style': 'dashed', 'line-dash-pattern': [10, 6], 'underlay-color': c.mark, 'underlay-opacity': 0.22, 'underlay-padding': 5,
      } },
      { selector: 'node.onpath', style: { 'border-width': 3.5 } },
      { selector: 'edge.pulse', style: { width: 6, 'underlay-opacity': 0.45 } },
      { selector: 'node.hover', style: { 'border-width': 3.5 } },
      { selector: 'node.faded', style: { opacity: 0.1 } },
      { selector: 'node:selected, node.sel', style: {
        'border-width': 4, 'border-color': c.acc, 'underlay-color': c.acc, 'underlay-opacity': 0.22,
        'underlay-padding': 12, 'underlay-shape': 'ellipse',
      } },
    ];
    for (const t of this.typeKeys) {
      st.push({ selector: `node[type = "${t}"]`, style: { shape: TYPE_META[t].shape, 'background-image': iconDataUri(t, c.ink) } });
    }
    const levelColour: Record<RiskLevel, string> = { low: c.low, medium: c.medium, high: c.high, critical: c.critical };
    for (const l of this.levelKeys) {
      const col = levelColour[l];
      const glow = l === 'critical' ? { 'underlay-color': col, 'underlay-opacity': 0.26, 'underlay-padding': 14, 'underlay-shape': 'ellipse' }
        : l === 'high' ? { 'underlay-color': col, 'underlay-opacity': 0.16, 'underlay-padding': 10, 'underlay-shape': 'ellipse' }
        : {};
      st.push({ selector: `node[riskLevel = "${l}"]`, style: { 'border-color': col, 'background-color': col, ...glow } });
    }
    this.cy.style(st);
    this.paint();
  }

  // ---- data ----

  /** Rebuilds elements for the current graph, honouring type and risk filters, then lays them out. */
  private rebuild() {
    const cy = this.cy!;
    const g = this.store.graph();
    cy.elements().remove();
    if (!g) return;

    const hiddenT = this.store.hiddenTypes();
    const hiddenL = this.store.hiddenLevels();
    const visible = new Set(g.nodes.filter(n => !hiddenT.has(n.data.type) && !hiddenL.has(n.data.riskLevel)).map(n => n.data.id));

    const els: ElementDefinition[] = [
      ...g.nodes.filter(n => visible.has(n.data.id)).map(n => ({
        group: 'nodes' as const,
        data: { id: n.data.id, label: n.data.label, type: n.data.type, riskLevel: n.data.riskLevel, riskScore: n.data.riskScore },
      })),
      ...g.edges.filter(e => visible.has(e.data.source) && visible.has(e.data.target)).map(e => ({
        group: 'edges' as const,
        data: {
          id: e.data.id, source: e.data.source, target: e.data.target, label: e.data.label,
          susp: e.data.suspicious ? 1 : 0, evidenceId: e.data.evidenceId,
        },
      })),
    ];
    cy.add(els);
    if (!visible.size) return;

    // Options are passed through as-is; fcose's typings are not part of cytoscape's core types.
    const layoutOpts: any = {
      name: 'fcose', quality: 'proof', animate: false, nodeRepulsion: 22000,
      idealEdgeLength: 170, nodeSeparation: 140, padding: 50, randomize: true,
    };
    const refit = () => { cy.resize(); cy.fit(cy.elements(':visible'), 50); this.paint(); };
    cy.one('layoutstop', refit);
    cy.layout(layoutOpts).run();
    setTimeout(refit, 600);
  }

  private paint() {
    const cy = this.cy;
    if (!cy) return;
    const path = this.store.path();
    const selected = this.store.selectedId();
    cy.batch(() => {
      cy.elements().removeClass('faded near onpath sel lbl pulse');
      if (this.store.showAllLabels()) cy.edges().addClass('lbl');
      if (path) {
        const onEdges = new Set(path.steps.map(s => s.relationship.id));
        const onNodes = new Set(path.sequence.map(n => n.id));
        cy.elements().forEach(x => {
          const id = x.id();
          const on = x.isEdge() ? onEdges.has(id) : onNodes.has(id);
          x.toggleClass('onpath', on);
          x.toggleClass('faded', !on);
        });
      } else if (selected) {
        const n = cy.getElementById(selected);
        if (n.nonempty()) {
          const hood = n.closedNeighborhood();
          cy.elements().not(hood).addClass('faded');
          hood.edges().addClass('near');
        }
      }
      if (selected) cy.getElementById(selected).addClass('sel');
    });
  }

  private pulseStep(i: number) {
    const step = this.store.path()?.steps[i - 1];
    if (!step || !this.cy) return;
    const edge = this.cy.getElementById(step.relationship.id);
    edge.addClass('pulse');
    setTimeout(() => edge.removeClass('pulse'), 260);
  }

  private flash(evidenceId: string | null) {
    if (!evidenceId || !this.cy) return;
    const edges = this.cy.edges().filter(e => e.data('evidenceId') === evidenceId);
    edges.removeClass('faded').addClass('near pulse');
    setTimeout(() => edges.removeClass('pulse'), 500);
  }

  private showTip(node: NodeSingular) {
    node.addClass('hover');
    const n = this.nodes().find(x => x.id === node.id());
    if (!n) return;
    const pos = node.renderedPosition();
    const width = this.cy!.width();
    this.tip.set({
      label: n.label, type: n.type, score: n.riskScore, level: n.riskLevel,
      first: formatTs(n.firstSeen), last: formatTs(n.lastSeen),
      x: Math.min(pos.x + 18, width - 230), y: Math.max(pos.y - 20, 8),
    });
  }
}
