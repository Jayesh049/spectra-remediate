import { Component } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';

@Component({
  selector: 'app-unsafe',
  template: `<div [innerHTML]="trusted"></div>`,
})
export class UnsafeComponent {
  trusted: any;
  constructor(private sanitizer: DomSanitizer) {
    // INTENTIONALLY VULNERABLE
    this.trusted = this.sanitizer.bypassSecurityTrustHtml(this.userHtml());
  }
  userHtml() {
    return (window as any).USER_HTML || '<b>hi</b>';
  }
}
