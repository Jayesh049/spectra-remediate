/*
 * Labelled vulnerable rendering: untrusted HTML reaches the page.
 */
import React from 'react';

// CWE-79
export function Comment({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

// CWE-79
export function Banner({ bio }) {
  return <section dangerouslySetInnerHTML={{ __html: bio }} />;
}

// CWE-79
export function Legacy({ node, html }) {
  node.innerHTML = html;
  return null;
}
