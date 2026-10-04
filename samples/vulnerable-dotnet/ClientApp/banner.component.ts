import { Component } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';

@Component({
  selector: 'app-banner',
  template: `<div [innerHTML]="html"></div>`,
})
export class BannerComponent {
  html: any;
  constructor(sanitizer: DomSanitizer) {
    this.html = sanitizer.bypassSecurityTrustHtml((window as any).BANNER || '');
  }
}
