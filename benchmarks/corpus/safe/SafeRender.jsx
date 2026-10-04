/*
 * Safe rendering. React escapes text by default, so none of this is an injection; a finding here
 * counts against precision.
 */
import React from 'react';

export function Comment({ text }) {
  return <div className="comment">{text}</div>;
}

export function Profile({ bio, name }) {
  return (
    <section>
      <h2>{name}</h2>
      <p>{bio}</p>
    </section>
  );
}

// A comment that mentions dangerouslySetInnerHTML must not be treated as code.
export function Note({ note }) {
  return <aside title="dangerouslySetInnerHTML is not used here">{note}</aside>;
}
