import { Component, HostListener, computed, inject, signal } from '@angular/core';
import { ApiService } from '../../core/services/api.service';
import { InvestigationStore, type FlowKey } from '../../core/state/investigation.store';

@Component({
  selector: 'app-top-bar',
  styles: [':host{display:contents}'],
  template: `
  <header class="top">
    <div class="brand">
      <svg viewBox="0 0 26 26" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
        <circle cx="6" cy="7" r="3"/><circle cx="20" cy="6" r="3"/>
        <circle cx="13" cy="20" r="3.4" fill="#f4475f" stroke="#f4475f"/>
        <path d="M8.6 8.6 11.4 17M17.8 8.3 14.6 17M9 6.8h8"/>
      </svg>
      ThreatGraph AI
    </div>

    <form class="search" (submit)="onSearch($event)" role="search">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
        <circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>
      </svg>
      <input #box
        [value]="query()"
        (input)="query.set(box.value)"
        list="ents"
        placeholder="Search IP, domain, hash, host or alert  ( / )"
        autocomplete="off"
        aria-label="Search entities" />
      <datalist id="ents">
        @for (n of store.graph()?.nodes ?? []; track n.data.id) {
          <option [value]="n.data.label">{{ n.data.type }}</option>
        }
      </datalist>
      <button class="btn primary" type="submit">Investigate</button>
    </form>

    <select class="btn" aria-label="Demo scenario" (change)="onScenario($event)">
      <option value="">Demo scenarios…</option>
      @for (s of store.scenarios(); track s.id) {
        <option [value]="s.id" [selected]="s.id === store.focusId()">{{ s.label }}</option>
      }
    </select>

    <div class="flow" aria-label="Demo progress">
      @for (f of steps; track f.key; let i = $index) {
        @if (i) { <b>—</b> }
        <span [class.done]="store.flow()[f.key]" [class.next]="nextKey() === f.key">
          <i>{{ store.flow()[f.key] ? '✓' : i + 1 }}</i>{{ f.label }}
        </span>
      }
    </div>

    <div class="status" [class.busy]="store.status().busy" role="status">
      <i></i><span>{{ store.status().text }}</span>
    </div>
    <span class="note" title="Prototype: synthetic dataset, AI responses may be simulated offline">Synthetic data</span>
  </header>`,
})
export class TopBarComponent {
  readonly store = inject(InvestigationStore);
  private api = inject(ApiService);

  readonly query = signal('');
  readonly steps: { key: FlowKey; label: string }[] = [
    { key: 'search', label: 'Search' },
    { key: 'select', label: 'Select entity' },
    { key: 'path', label: 'Attack path' },
    { key: 'ai', label: 'AI investigation' },
  ];
  readonly nextKey = computed(() => this.steps.find(s => !this.store.flow()[s.key])?.key ?? null);

  onSearch(event: Event) {
    event.preventDefault();
    const q = this.query().trim();
    if (!q) return;
    this.api.search(q).subscribe({
      next: results => {
        if (results.length) this.store.loadFocus(results[0].id);
        else this.store.noMatch(q);
      },
      error: () => this.store.loadFocus(this.store.focusId()),
    });
  }

  onScenario(event: Event) {
    const id = (event.target as HTMLSelectElement).value;
    if (!id) return;
    this.query.set(this.store.graph()?.nodes.find(n => n.data.id === id)?.data.label ?? '');
    this.store.loadFocus(id);
  }

  /** "/" focuses search; Escape clears the path, then the selection. */
  @HostListener('document:keydown', ['$event'])
  onKey(e: KeyboardEvent) {
    const typing = /INPUT|SELECT|TEXTAREA/.test(document.activeElement?.tagName ?? '');
    if (e.key === '/' && !typing) {
      e.preventDefault();
      (document.querySelector('.search input') as HTMLInputElement | null)?.focus();
    }
    if (e.key === 'Escape') {
      if (typing) { (document.activeElement as HTMLElement).blur(); return; }
      if (this.store.path()) this.store.clearPath();
      else this.store.clearSelection();
    }
  }
}
