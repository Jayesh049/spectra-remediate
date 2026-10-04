'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';

export default function ShieldPage() {
  const router = useRouter();
  const [status, setStatus] = useState<any>(null);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    api('/shield/status').then(setStatus);
  }, [router]);

  return (
    <div className="stack-gap">
      <div>
        <h1 className="h1">Shield</h1>
        <p className="muted">Coming free with your plan · Cloudflare Workers edge</p>
      </div>
      <div className="panel stack-gap">
        <div className="badge badge-success">$0 — non-chargeable</div>
        <p>
          When live traffic contains thousands of safe IPs and <strong>one</strong> malicious IP, that IP
          is blocked at the edge before origin. Legitimate traffic is uninterrupted.
        </p>
        <div className="metric-label">TC-SHIELD-001 — Needle in haystack</div>
        <ol className="muted">
          <li>~1000+ benign clients succeed — none blocked</li>
          <li>One attacker IP (SQLi/XSS / auth burst) is scored and blocked</li>
          <li>Safe IPs continue with zero collateral damage</li>
          <li>Blocked IP stays denied until TTL / manual unblock</li>
          <li>Visible in UI + audit event <code>ip_blocked</code></li>
        </ol>
        <pre className="pre">{JSON.stringify(status, null, 2)}</pre>
        <p className="muted">
          Implementation lives in <code>apps/shield-worker</code> (Durable Object per tenant+IP). Deferred
          until Remediate loop is proven.
        </p>
      </div>
    </div>
  );
}
