// Fixtures for React: addresses from the URL used as links, and React Router hooks as sources.
import { sanitizeUrl } from '@braintree/sanitize-url';
import React from 'react';
import { useParams, useSearchParams } from 'react-router-dom';

export function Continue({ user }: { user: { avatar: string } }) {
  const [params] = useSearchParams();
  const next = params.get('next') ?? '';
  const { id } = useParams();
  return (
    <div>
      // ruleid: aise.javascript.xss.tainted-url-attribute
      <a href={next}>continue</a>
      // ok: aise.javascript.xss.tainted-url-attribute
      <a href={sanitizeUrl(next)}>continue safely</a>
      // ok: aise.javascript.xss.tainted-url-attribute
      <a href={`/users/${id}`}>profile</a>
      // ok: aise.javascript.xss.tainted-url-attribute
      <img src={user.avatar} />
    </div>
  );
}

export function openHelp() {
  const target = new URLSearchParams(window.location.search).get('help');
  // ruleid: aise.javascript.xss.tainted-url-attribute
  window.open(target ?? '/help');
}
