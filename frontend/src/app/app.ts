import { Component, inject } from '@angular/core';
import { InvestigationStore } from './core/state/investigation.store';
import { TopBarComponent } from './features/top-bar/top-bar.component';
import { ThreatGraphComponent } from './features/threat-graph/threat-graph.component';
import { SidePanelComponent } from './features/side-panel/side-panel.component';
import { TimelineComponent } from './features/timeline/timeline.component';

@Component({
  selector: 'app-root',
  imports: [TopBarComponent, ThreatGraphComponent, SidePanelComponent, TimelineComponent],
  templateUrl: './app.html',
  styleUrl: './app.scss',
})
export class App {
  constructor() {
    // Created eagerly so the first graph load starts before any child is rendered.
    inject(InvestigationStore);
  }
}
