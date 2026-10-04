// Fixtures for browser-side rules (coverage wave 1): tokens in web storage, window messages, and
// HTML inserted through jQuery or Angular's Renderer2.
import { Component, ElementRef, Renderer2 } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import * as $ from 'jquery';

export class AuthStore {
  save(token: string, user: object) {
    // ruleid: aise.javascript.storage.sensitive-web-storage
    localStorage.setItem('access_token', token);
    // ruleid: aise.javascript.storage.sensitive-web-storage
    sessionStorage.setItem('session', this.refreshToken);
    // ok: aise.javascript.storage.sensitive-web-storage
    localStorage.setItem('user_data', JSON.stringify(user));
    // ok: aise.javascript.storage.sensitive-web-storage
    localStorage.setItem('theme', 'dark');
  }

  legacy(jwt: string) {
    // ruleid: aise.javascript.storage.sensitive-web-storage
    localStorage.token = jwt;
  }

  refreshToken = '';
}

export function listen() {
  // ruleid: aise.javascript.xss.postmessage-origin
  window.addEventListener('message', (event) => {
    document.title = event.data.title;
  });
}

export function reply(frame: Window, data: { total: number }) {
  // ruleid: aise.javascript.exposure.postmessage-wildcard
  frame.postMessage(data, '*');
  // ok: aise.javascript.exposure.postmessage-wildcard
  frame.postMessage(data, 'https://app.example.org');
}

@Component({ selector: 'app-note', template: '<div #box></div>' })
export class NoteComponent {
  constructor(private el: ElementRef, private renderer: Renderer2, private route: ActivatedRoute) {}

  show() {
    // The note arrives in the link: ?note=<img src=x onerror=...>
    const note = this.route.snapshot.queryParamMap.get('note') ?? '';
    // ruleid: aise.javascript.xss.library-html-sink
    $('#note').html(note);
    // ok: aise.javascript.xss.library-html-sink
    $('#note').text(note);
    // ok: aise.javascript.xss.library-html-sink
    $('#note').html('<b>Saved</b>');
    // ruleid: aise.javascript.xss.library-html-sink
    $('#list').append('<li>' + note + '</li>');
    // ok: aise.javascript.xss.library-html-sink
    $('#list').append(this.el.nativeElement);
    // ruleid: aise.javascript.xss.library-html-sink
    this.renderer.setProperty(this.el.nativeElement, 'innerHTML', note);
    // ok: aise.javascript.xss.library-html-sink
    this.renderer.setProperty(this.el.nativeElement, 'textContent', note);
  }

  // A value the component built itself, as in a third-party widget: not from the URL, not a finding.
  render(count: number) {
    // ok: aise.javascript.xss.library-html-sink
    $('#count').html('<b>' + count + '</b> items');
  }
}
