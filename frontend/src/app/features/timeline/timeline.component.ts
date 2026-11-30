import { Component, computed, inject } from '@angular/core';
import { InvestigationStore } from '../../core/state/investigation.store';
import { timeOnly } from '../../core/ui/format';

/** Bottom strip of events for the current graph. Ported from the prototype's renderTimeline. */
@Component({
  selector: 'app-timeline',
  styles: [':host{display:contents}'],
  template: `
  <div class="tl-h">
    <b>Event timeline</b>
    <span>{{ events().length }} events · {{ suspiciousCount() }} on suspicious relationships</span>
    <button class="btn" style="margin-left:auto;padding:3px 10px" (click)="store.toggleTimeline()">
      {{ store.timelineOpen() ? 'Collapse' : 'Expand' }}
    </button>
  </div>
  @if (store.timelineOpen()) {
    <div class="tl-row">
      @for (e of events(); track e.id) {
        <button class="evc"
          [class.on]="store.flashEventId() === e.id"
          [class.dim]="isDimmed(e.id)"
          (click)="store.flashEvent(e.id)">
          <div class="h">
            <span class="dot" [style.background]="suspicious().has(e.id) ? 'var(--crit)' : 'var(--low)'"></span>
            {{ time(e.timestamp) }} · {{ e.type }}
          </div>
          <p>{{ e.description }}</p>
        </button>
      }
    </div>
  }`,
})
export class TimelineComponent {
  readonly store = inject(InvestigationStore);
  readonly events = computed(() => this.store.timelineEvents());
  readonly suspicious = computed(() => this.store.suspiciousEvidence());
  readonly suspiciousCount = computed(() => this.events().filter(e => this.suspicious().has(e.id)).length);

  time(ts: string) { return timeOnly(ts); }

  isDimmed(id: string): boolean {
    const relevant = this.store.relevantEvidence();
    return !!relevant && !relevant.has(id);
  }
}
