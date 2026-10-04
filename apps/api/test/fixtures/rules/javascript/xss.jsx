// Fixtures for aise.javascript.xss.tainted-html.
import React from 'react';
import DOMPurify from 'dompurify';

export function renderComment(el) {
  const html = location.search;
  // ruleid: aise.javascript.xss.tainted-html
  el.innerHTML = '<b>' + html + '</b>';
}

export function renderSafely(el) {
  const html = location.search;
  // ok: aise.javascript.xss.tainted-html
  el.textContent = html;
}

export function renderSanitised(el) {
  const html = DOMPurify.sanitize(location.search);
  // ok: aise.javascript.xss.tainted-html
  el.innerHTML = html;
}

export function renderStatic(el) {
  // ok: aise.javascript.xss.tainted-html
  el.innerHTML = '<b>hello</b>';
}

export function writeQuery() {
  const value = new URLSearchParams(window.location.search).get('q');
  // ruleid: aise.javascript.xss.tainted-html
  document.write('<p>' + value + '</p>');
}

export function Comment({ html }) {
  // ruleid: aise.javascript.xss.unsanitised-html-sink
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

export function SafeComment({ html }) {
  const clean = DOMPurify.sanitize(html);
  // ok: aise.javascript.xss.unsanitised-html-sink
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}

export function StaticBanner() {
  // ok: aise.javascript.xss.unsanitised-html-sink
  return <div dangerouslySetInnerHTML={{ __html: '<b>welcome</b>' }} />;
}
