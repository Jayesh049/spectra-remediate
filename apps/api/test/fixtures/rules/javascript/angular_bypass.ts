// Fixtures for Angular: calls that switch its sanitising off, and ActivatedRoute parameters as sources.
import { Component, OnInit } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';
import { ActivatedRoute } from '@angular/router';

@Component({ selector: 'app-embed', template: '<iframe [src]="frame"></iframe>' })
export class EmbedComponent implements OnInit {
  frame: unknown;
  logo: unknown;

  constructor(private route: ActivatedRoute, private sanitizer: DomSanitizer) {}

  ngOnInit(): void {
    const src = this.route.snapshot.queryParamMap.get('src') ?? '';
    // ruleid: aise.javascript.xss.angular-trust-bypass
    this.frame = this.sanitizer.bypassSecurityTrustResourceUrl(src);
    // ok: aise.javascript.xss.angular-trust-bypass
    this.logo = this.sanitizer.bypassSecurityTrustUrl('https://cdn.example.com/logo.svg');
    const next = this.route.snapshot.queryParams['returnUrl'];
    // ruleid: aise.javascript.redirect.tainted-url
    window.location.href = next;

    const comment = this.route.snapshot.queryParamMap.get('comment') ?? '';
    // ruleid: aise.javascript.xss.unsanitised-html-sink
    this.sanitizer.bypassSecurityTrustHtml(comment);
    const data = { image: '<svg/>' };
    const challenge = { description: '<b>hint</b>' };
    // ok: aise.javascript.xss.unsanitised-html-sink — Juice captcha / score-board shape
    this.sanitizer.bypassSecurityTrustHtml(data.image);
    // ok: aise.javascript.xss.unsanitised-html-sink
    this.sanitizer.bypassSecurityTrustHtml(challenge.description as string);
  }
}
