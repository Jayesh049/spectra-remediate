import { Component } from '@angular/core';
import { DomSanitizer, SafeHtml } from '@angular/platform-browser';
import { ActivatedRoute } from '@angular/router';

@Component({
  selector: 'lab-unsafe',
  template: '<div [innerHTML]="html"></div><a [href]="link">open</a>',
})
export class UnsafeComponent {
  html: SafeHtml = '';
  link = 'javascript:alert(1)';

  constructor(sanitizer: DomSanitizer, route: ActivatedRoute) {
    const q = route.snapshot.queryParamMap.get('q') ?? '';
    this.html = sanitizer.bypassSecurityTrustHtml(q);
    localStorage.setItem('authToken', q);
  }
}
