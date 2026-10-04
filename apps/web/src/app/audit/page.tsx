'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';

export default function AuditPage() {
  const router = useRouter();
  const [events, setEvents] = useState<any[]>([]);
  const [members, setMembers] = useState<any[]>([]);
  const [sso, setSso] = useState<any>(null);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    Promise.all([api('/audit'), api('/members'), api('/auth/sso/config')]).then(
      ([a, m, s]) => {
        setEvents(a.events);
        setMembers(m.members);
        setSso(s);
      }
    );
  }, [router]);

  return (
    <div className="stack-gap">
      <div>
        <h1 className="h1">Audit & Access</h1>
        <p className="muted">Append-only audit stream · RBAC · SSO-ready</p>
      </div>
      <div className="grid grid-2">
        <div className="panel">
          <div className="metric-label" style={{ marginBottom: 12 }}>
            Members
          </div>
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Email</th>
                <th>Role</th>
              </tr>
            </thead>
            <tbody>
              {members.map((m) => (
                <tr key={m.id}>
                  <td>{m.name}</td>
                  <td className="muted">{m.email}</td>
                  <td>
                    <span className="badge">{m.role}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="panel stack-gap">
          <div className="metric-label">SSO config</div>
          <pre className="pre">{JSON.stringify(sso, null, 2)}</pre>
        </div>
      </div>
      <div className="panel">
        <div className="metric-label" style={{ marginBottom: 12 }}>
          Audit events
        </div>
        <table className="table">
          <thead>
            <tr>
              <th>When</th>
              <th>Action</th>
              <th>Resource</th>
            </tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.id}>
                <td className="muted">{new Date(e.createdAt).toLocaleString()}</td>
                <td>{e.action}</td>
                <td className="muted">
                  {e.resourceType} {e.resourceId?.slice?.(0, 8)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
