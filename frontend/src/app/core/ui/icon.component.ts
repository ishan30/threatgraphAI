import { Component, computed, inject, input } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';
import type { EntityType } from '../models/graph.types';
import { iconSvg } from './format';

/**
 * Entity-type icon. Angular's sanitizer strips SVG from [innerHTML], so the markup is marked trusted.
 * This is safe because it is built only from the constants in format.ts, never from data.
 */
@Component({
  selector: 'app-icon',
  template: `<span class="ico" [innerHTML]="svg()"></span>`,
  styles: [':host{display:inline-flex;flex:none}.ico{display:inline-flex;width:100%;height:100%}.ico svg{width:100%;height:100%;display:block}'],
})
export class IconComponent {
  private sanitizer = inject(DomSanitizer);
  readonly type = input.required<EntityType>();
  readonly color = input('currentColor');
  readonly svg = computed(() => this.sanitizer.bypassSecurityTrustHtml(iconSvg(this.type(), this.color())));
}
