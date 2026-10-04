// A message listener that checks where each message came from: nothing to report.
const TRUSTED = 'https://app.example.org';

export function listen() {
  // ok: aise.javascript.xss.postmessage-origin
  window.addEventListener('message', onMessage);
}

function onMessage(event: MessageEvent) {
  if (event.origin !== TRUSTED) return;
  document.title = event.data.title;
}
