import { Component, computed, inject } from '@angular/core';
import type { AttackPathStep, EntityType, GraphNodeData, RiskLevel } from '../../core/models/graph.types';
import { AI_STAGES, InvestigationStore } from '../../core/state/investigation.store';
import { IconComponent } from '../../core/ui/icon.component';
import {
  LEVEL_LABEL, LEVEL_VAR, REL_LABEL, TYPE_META, formatTs, isMono, timeOnly,
} from '../../core/ui/format';

/** Side panel: fixed header, three tabs. Ported from the prototype's renderHeader, renderDetails, renderPath, renderAI. */
@Component({
  selector: 'app-side-panel',
  imports: [IconComponent],
  styles: [':host{display:contents}.sk{height:14px;margin:12px 0;background:#161616;border-radius:0}.sk.short{width:55%}.skeleton-head{display:grid;gap:6px}'],
  template: `
  @let d = store.detail();
  @let entity = d?.entity;
  <div class="ph">
    @if (entity) {
      <div>
        <div class="kind"><app-icon [type]="entity.type" />{{ TYPE_META[entity.type].name }}@if (entity.id === store.focusId()) { · search focus }</div>
        <h2 class="ent" [class.mono]="isMono(entity.type)">{{ entity.label }}</h2>
      </div>
      <div class="sc">
        <b [style.color]="levelColour(entity.risk.level)">{{ entity.risk.score }}</b>
        <small [style.color]="levelColour(entity.risk.level)">{{ LEVEL_LABEL[entity.risk.level] }} risk</small>
      </div>
      <div class="acts">
        <button class="btn" (click)="explore()">{{ store.path() ? 'Attack path shown' : 'Explore attack path' }}</button>
        <button class="btn ai" (click)="investigate()">{{ aiDone() ? 'View AI investigation' : 'Investigate with AI' }}</button>
      </div>
    } @else {
      <div class="skeleton-head"><div class="sk"></div><div class="sk short"></div></div>
    }
  </div>

  <nav class="tabs" role="tablist">
    <button role="tab" [class.on]="store.tab() === 'details'" (click)="store.setTab('details')">Entity details</button>
    <button role="tab" [class.on]="store.tab() === 'path'" (click)="store.setTab('path')">Attack path</button>
    <button role="tab" [class.on]="store.tab() === 'ai'" (click)="store.setTab('ai')">
      AI investigation@if (aiDone()) { <span class="rd"></span> }
    </button>
  </nav>

  <div class="pane">
    @switch (store.tab()) {
      @case ('details') {
        @if (d) {
          <p class="desc">{{ d.entity.description }}</p>

          <div class="card">
            <h4>Risk breakdown</h4>
            <div class="meter" style="margin-top:6px"><i [style.left.%]="d.entity.risk.score"></i></div>
            <div class="ticks"><span>0</span><span>30</span><span>60</span><span>80</span><span>100</span></div>
            <h4 style="margin:14px 0 0">Why this score <small style="font-weight:500;color:var(--ink2)">· rule engine, not AI</small></h4>
            @if (d.entity.risk.hits.length) {
              <ul class="hits">
                @for (h of d.entity.risk.hits; track $index) {
                  <li>
                    <b>+{{ h.points }}</b>
                    <span>{{ h.rule }}<br>
                      <small>{{ h.viaEntityId === d.entity.id ? 'this entity' : 'via ' + h.viaLabel + ' · ' + h.hops + ' hop' + (h.hops > 1 ? 's · half weight' : '') }}</small>
                    </span>
                  </li>
                }
              </ul>
            } @else {
              <p class="desc" style="margin:8px 0 0">No risk indicators reachable through suspicious relationships.</p>
            }
          </div>

          <div class="card">
            <dl class="facts">
              <dt>First seen</dt><dd>{{ fmt(d.entity.firstSeen) }}</dd>
              <dt>Last seen</dt><dd>{{ fmt(d.entity.lastSeen) }}</dd>
              @for (f of fieldEntries(d.entity.fields); track f.key) {
                <dt>{{ f.key }}</dt>
                <dd [class.mono]="isMonoField(f.key)" style="font-size:12.5px">{{ f.value }}</dd>
              }
            </dl>
          </div>

          @if (d.alerts.length) {
            <div class="card">
              <h4>Associated alerts</h4>
              @for (a of d.alerts; track a.id) {
                <div class="rel">
                  <span>
                    <button class="link" (click)="store.select(a.id)">{{ a.label }}</button><br>
                    <small style="color:var(--ink2)">{{ a.description }}</small>
                  </span>
                  <span class="tag" [class.sus]="a.severity === 'high'" [class.obs]="a.severity !== 'high'">{{ a.fields['Severity'] }}</span>
                </div>
              }
            </div>
          }

          <div class="card">
            <h4>Relationships ({{ d.relationships.length }})</h4>
            @for (r of d.relationships; track r.relationship.id) {
              <div class="rel">
                <span>
                  <span class="rtype">{{ r.direction === 'out' ? '→' : '←' }} {{ r.relationship.type }}</span><br>
                  <button class="link" [class.mono]="isMonoOther(r.otherId)" (click)="store.select(r.otherId)">{{ r.otherLabel }}</button>
                  @if (r.relationship.suspicious) { <span class="tag sus">suspicious</span> }
                </span>
                <span class="t">{{ time(r.relationship.timestamp) }}</span>
              </div>
            }
          </div>

          <div class="card">
            <h4>Evidence ({{ d.events.length }} events)</h4>
            @for (e of d.events; track e.id) {
              <div class="ev">
                <div class="h"><span class="tag obs">Observed</span><span class="mono">{{ e.id }}</span><span>{{ fmt(e.timestamp) }}</span><span class="mono">{{ e.type }}</span></div>
                {{ e.description }}
              </div>
            }
          </div>
        } @else {
          <div class="card"><div class="sk"></div><div class="sk"></div><div class="sk short"></div></div>
        }
      }

      @case ('path') {
        @let p = store.path() ?? store.pathPreview();
        @if (!p || !p.found) {
          <div class="empty">
            <b>No potential attack path</b>
            {{ entity?.label ?? store.activeId() }} has no suspicious relationships in the dataset. Not every connection is malicious.<br><br>
            <button class="btn" (click)="store.loadFocus('ep-001')">Try FINANCE-LAPTOP-01</button>
          </div>
        } @else {
          <div class="kind"><span class="tag hyp">Potential attack path</span> not a confirmed attack</div>
          @if (p.swarm?.detected) {
            @let sw = p.swarm!;
            <div class="swarm">
              <div class="kind"><span class="tag sus">Agent swarm attack</span> rule engine, not AI</div>
              <p class="headline" style="margin:8px 0 4px"><span class="em">{{ sw.pattern }}</span></p>
              <p class="desc" style="margin:0 0 10px">{{ sw.agents }} agents on the path · {{ sw.spawnedTasks }} sub-agent tasks spawned · {{ sw.categories.length }} attack categories</p>
              @for (c of sw.categories; track c.key) {
                <div class="cat">
                  <div class="h">
                    <b>{{ c.name }}</b>
                    <a class="tech" [href]="mitreUrl(c.technique.id)" target="_blank" rel="noopener" [title]="c.technique.tactic + ': ' + c.technique.name"><span class="mono">{{ c.technique.id }}</span></a>
                  </div>
                  <p>{{ c.finding }}</p>
                  <div class="ids">@for (e of c.evidenceIds; track e) { <span class="tag obs mono">{{ e }}</span> }</div>
                </div>
              }
            </div>
          }
          @if (p.swarm?.detected) {
          <p class="headline">
            {{ p.steps.length }} suspicious relationships link
            <span class="em">{{ countOf(p.sequence, 'agent') }} agents</span>,
            <span class="em">{{ countOf(p.sequence, 'tool') }} tools</span> and
            <span class="em">{{ countOf(p.sequence, 'alert') }} alerts</span>.
          </p>
          } @else {
          <p class="headline">
            {{ p.steps.length }} suspicious relationships link
            <span class="em">{{ countOf(p.sequence, 'ip') }} external IPs</span> to
            <span class="em">{{ countOf(p.sequence, 'alert') }} alerts</span> on
            <span class="em">{{ endpointLabel(p.sequence) }}</span>.
          </p>
          }
          <div class="chain">
            @for (n of p.sequence; track n.id; let i = $index) {
              @if (i) { <em>→</em> }
              <button class="pill link" (click)="store.select(n.id)">
                <app-icon [type]="n.type" />{{ n.label }}
              </button>
            }
          </div>
          @let tactics = tacticsOf(p.steps);
          @if (tactics.length) {
            <div class="kind" style="margin-top:4px">MITRE ATT&amp;CK / ATLAS tactics <small style="text-transform:none;letter-spacing:0;font-weight:500">· analyst mapping</small></div>
            <div class="tactics">
              @for (t of tactics; track t; let i = $index) {
                @if (i) { <em>→</em> }
                <span class="pill">{{ t }}</span>
              }
            </div>
          }
          @if (!store.path()) {
            <div class="acts"><button class="btn primary" (click)="store.showPath()">Highlight on graph</button></div>
          }
          @for (s of p.steps; track s.relationship.id; let i = $index) {
            <div class="step" [class.lit]="!store.path() || store.litSteps() > i">
              <span class="num">{{ s.order }}</span>
              <div>
                <div class="ln">{{ s.source.label }} <span>{{ relLabel(s.relationship.type) }}</span> {{ s.target.label }}</div>
                <div class="ev" style="padding:2px 0;border:0">
                  <div class="h"><span class="tag obs">Observed</span><span class="mono">{{ s.event.id }}</span><span>{{ fmt(s.event.timestamp) }}</span></div>
                  {{ s.event.description }}
                </div>
                <p class="why"><b style="color:var(--ink)">Why it matters:</b> {{ s.why }}</p>
                @if (s.mitre.length) {
                  <div class="mitre">
                    @for (t of s.mitre; track t.id) {
                      <a class="tech" [href]="mitreUrl(t.id)" target="_blank" rel="noopener" [title]="t.tactic + ': ' + t.name">
                        <span class="mono">{{ t.id }}</span> {{ t.name }}
                      </a>
                    }
                  </div>
                }
              </div>
            </div>
          }
        }
      }

      @case ('ai') {
        @let st = aiState();
        @if (!st) {
          <p class="headline" style="margin-top:0">
            Ask Claude to explain what the evidence around <span class="em">{{ entity?.label }}</span> suggests.
          </p>
          <p class="desc">Claude receives the entities and events within two hops of this entity, plus the engine's risk score. It explains them and suggests next steps. It cannot add entities, edit evidence or change the score.</p>
          <button class="btn ai" (click)="store.runAi()" style="padding:10px 16px">Investigate with AI</button>
        } @else if (st.status === 'loading') {
          <p class="headline">Investigating {{ entity?.label }}…</p>
          <ul class="stages">
            @for (label of stages; track $index; let i = $index) {
              <li [class.done]="i < st.stage" [class.now]="i === st.stage"><i></i>{{ label }}</li>
            }
          </ul>
        } @else if (st.status === 'error') {
          <p class="headline">{{ st.error }}</p>
          <button class="btn" (click)="store.runAi()">Try again</button>
        } @else if (st.result) {
          @let r = st.result;
          <div class="kind">
            <span class="tag hyp">AI hypothesis</span>
            @if (r.meta.source === 'fallback') {
              <span class="tag sus" style="margin-left:6px">Offline sample, not live AI ({{ r.meta.fallbackReason }})</span>
            } @else {
              <span style="margin-left:6px">live · {{ r.meta.model }}</span>
            }
          </div>
          <p class="headline">{{ r.summary }}</p>
          <div class="meta">
            <span>Risk <b [style.color]="levelColour(r.riskLevel)">{{ LEVEL_LABEL[r.riskLevel] }} · {{ r.riskScore }}</b> <small>(engine)</small></span>
            <span>Confidence <b>{{ r.confidence }}</b></span>
            @if (r.meta.usage; as u) {
              <span [title]="'From the API response: ' + u.inputTokens + ' input tokens, ' + u.outputTokens + ' output tokens'">
                Tokens <b>{{ (u.inputTokens + u.outputTokens).toLocaleString() }}</b>
                <small>({{ u.inputTokens.toLocaleString() }} in · {{ u.outputTokens.toLocaleString() }} out · {{ (u.durationMs / 1000).toFixed(1) }} s)</small>
              </span>
            }
          </div>

          <div class="card">
            <h4>What probably happened</h4>
            <ol class="nar">
              @for (n of r.attackNarrative; track $index) {
                <li>{{ n.text }}
                  <div class="evs">@for (id of n.evidenceIds; track id) { <button (click)="store.flashEvent(id)">{{ id }}</button> }</div>
                </li>
              }
            </ol>
          </div>

          @if (r.suspiciousRelationships.length) {
            <div class="card">
              <h4>Suspicious relationships</h4>
              @for (f of r.suspiciousRelationships; track $index) {
                <div class="rel" style="display:block">
                  <span class="rtype">
                    <button class="link" (click)="store.select(f.source)">{{ labelOf(f.source) }}</button> →
                    <button class="link" (click)="store.select(f.target)">{{ labelOf(f.target) }}</button>
                  </span>
                  <div style="margin-top:3px">{{ f.reason }}</div>
                  <div class="evs">@for (id of f.evidenceIds; track id) { <button (click)="store.flashEvent(id)">{{ id }}</button> }</div>
                </div>
              }
            </div>
          }

          <div class="card">
            <h4>Recommended next steps</h4>
            <ol class="todo">@for (a of r.recommendedActions; track $index) { <li>{{ a }}</li> }</ol>
          </div>
          <div class="card">
            <h4>Limitations and alternative explanations</h4>
            <ul class="todo">@for (l of r.limitations; track $index) { <li>{{ l }}</li> }</ul>
          </div>
          <div class="check">✓ Evidence check: {{ r.meta.evidenceCheck.valid }}/{{ r.meta.evidenceCheck.cited }} cited IDs exist in the dataset
            @if (r.meta.droppedIds.length) { · {{ r.meta.droppedIds.length }} unknown IDs removed }
            @if (r.meta.droppedFindings) { · {{ r.meta.droppedFindings }} unsupported findings removed }
          </div>
          <div class="acts" style="margin-top:14px"><button class="btn" (click)="store.runAi()">Run again</button></div>
        }
      }
    }
  </div>`,
})
export class SidePanelComponent {
  readonly store = inject(InvestigationStore);

  readonly TYPE_META = TYPE_META;
  readonly LEVEL_LABEL = LEVEL_LABEL;
  readonly stages = AI_STAGES;
  readonly isMono = isMono;

  readonly entity = computed(() => this.store.detail()?.entity ?? null);
  readonly aiState = computed(() => this.store.ai()[this.store.activeId()] ?? null);
  readonly aiDone = computed(() => this.aiState()?.status === 'done');

  levelColour(level: RiskLevel) { return `var(${LEVEL_VAR[level]})`; }
  fmt(ts: string) { return formatTs(ts); }
  time(ts: string) { return timeOnly(ts); }
  relLabel(t: keyof typeof REL_LABEL) { return REL_LABEL[t]; }
  isMonoField(key: string) { return /SHA|Command|File/.test(key); }
  isMonoOther(id: string) { const t = this.store.graph()?.nodes.find(n => n.data.id === id)?.data.type; return !!t && isMono(t); }
  fieldEntries(fields: Record<string, string>) { return Object.entries(fields).map(([key, value]) => ({ key, value })); }

  countOf(nodes: GraphNodeData[], type: EntityType) { return nodes.filter(n => n.type === type).length; }
  /** Tactics in first-seen order along the path, for the kill-chain summary. */
  tacticsOf(steps: AttackPathStep[]) { return [...new Set(steps.flatMap(s => s.mitre.map(t => t.tactic)))]; }
  mitreUrl(id: string) {
    return id.startsWith('AML.')
      ? `https://atlas.mitre.org/techniques/${id}`
      : `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
  }
  endpointLabel(nodes: GraphNodeData[]) { return nodes.find(n => n.type === 'endpoint')?.label ?? 'one host'; }
  labelOf(id: string) { return this.store.graph()?.nodes.find(n => n.data.id === id)?.data.label ?? id; }

  explore() {
    if (this.store.path()) this.store.setTab('path');
    else this.store.showPath();
  }

  investigate() {
    if (this.aiDone()) this.store.setTab('ai');
    else this.store.runAi();
  }
}
