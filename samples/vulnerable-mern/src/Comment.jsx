import React from 'react';

// INTENTIONALLY VULNERABLE — XSS via dangerouslySetInnerHTML
export function Comment({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

export function Profile({ bio }) {
  return <section dangerouslySetInnerHTML={{ __html: bio }}></section>;
}
