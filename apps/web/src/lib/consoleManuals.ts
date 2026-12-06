export type ManualSection =
  | { type: 'steps'; title: string; steps: string[] }
  | { type: 'failures'; rows: Array<{ symptom: string; check: string }> }
  | { type: 'honesty'; body: string }
  | { type: 'links'; items: Array<{ label: string; href: string }> };

export type PhaseManualContent = {
  phaseId: number;
  route: string;
  job: string;
  prerequisites: string[];
  walkthrough: ManualSection[];
  tipSummary: string;
  tipAction?: { label: string; href: string };
};

export const MANUALS: Record<string, PhaseManualContent> = {
  posture: {
    phaseId: 0,
    route: '/',
    job: 'See what is open, fixed, and which project to look at first.',
    tipSummary: 'Open findings drive the severity mix. Pick a project card to jump into Security.',
    tipAction: { label: 'Open Security', href: '/security' },
    prerequisites: ['Signed in', 'At least one scanned project for rich counts'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: [
          'Read posture score and open / critical tiles.',
          'Use severity mix bars to see scanner vs workflow pressure.',
          'Open a project row to triage in Security.',
        ],
      },
      { type: 'honesty', body: 'Counts can be capped by list limits on large tenants.' },
    ],
  },
  security: {
    phaseId: 2,
    route: '/security',
    job: 'Triage code, secrets, and dependency findings in priority order.',
    tipSummary: 'Filter by kind and severity, then open a finding for risk and reachability.',
    tipAction: { label: 'Findings queue', href: '/findings' },
    prerequisites: ['Project uploaded or linked', 'Scan completed'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: [
          'Choose a project (or All projects).',
          'Filter Kind / Status / Priority / Severity.',
          'Open a finding for detail, risk, and fix paths.',
          'Optional: paste a path→contents map and Run preview-PR.',
        ],
      },
      {
        type: 'failures',
        rows: [
          { symptom: 'Empty list', check: 'Confirm project has a completed scan and status filter is not too narrow.' },
          { symptom: 'Scan disabled', check: 'Select a single project first.' },
        ],
      },
    ],
  },
  findings: {
    phaseId: 2,
    route: '/findings',
    job: 'Browse findings by project and kind, then open a remediation map.',
    tipSummary: 'Expand a project accordion, then click a finding title for the fix workflow.',
    tipAction: { label: 'Start Remediate', href: '/remediate' },
    prerequisites: ['Findings exist from scans or remediation sessions'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Filter project / severity / status.', 'Expand project → kind groups.', 'Open a finding for remediations.'],
      },
    ],
  },
  edgemap: {
    phaseId: 3,
    route: '/edgemap',
    job: 'See which endpoints exist, which are exposed, and OpenAPI drift.',
    tipSummary: 'Pick a project, Compute EDGEMAP, then refresh pulse / traffic charts.',
    tipAction: { label: 'Runtime alerts', href: '/alerts' },
    prerequisites: ['Project id', 'Optional OpenAPI or files for compute'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Select project.', 'Compute EDGEMAP.', 'Refresh pulse and review traffic by path.', 'Inspect drift rows.'],
      },
    ],
  },
  alerts: {
    phaseId: 3,
    route: '/alerts',
    job: 'Raise and detect runtime alerts from privacy-safe probe events.',
    tipSummary: 'Paste probe JSON, Run detect, then raise or filter alerts by severity.',
    tipAction: { label: 'Open Incidents', href: '/incidents' },
    prerequisites: ['Signed in'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Optionally raise a titled alert.', 'Paste events and Run detect.', 'Filter severity and open Incidents to correlate.'],
      },
    ],
  },
  shield: {
    phaseId: 3,
    route: '/shield',
    job: 'Read observer / shield control-plane status for the tenant.',
    tipSummary: 'Refresh to load shield health tiles. Use Help for field meanings.',
    tipAction: { label: 'EDGEMAP', href: '/edgemap' },
    prerequisites: ['API reachable'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Refresh status.', 'Review health tiles.', 'Follow Runtime alerts if probes are firing.'],
      },
    ],
  },
  incidents: {
    phaseId: 4,
    route: '/incidents',
    job: 'Correlate alerts into readable incidents with chain scores.',
    tipSummary: 'Select alerts, open an incident, then inspect narrative and graph walk.',
    tipAction: { label: 'Entity graph', href: '/entities' },
    prerequisites: ['Alerts available'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Refresh worklist.', 'Select alerts to attach.', 'Open incident.', 'On detail: review chain, entities, neighborhood graph.'],
      },
    ],
  },
  entities: {
    phaseId: 4,
    route: '/entities',
    job: 'Explore actors, IPs, and hosts; mark stop entities; walk neighborhoods.',
    tipSummary: 'Filter entities, Mark stop when needed, then Neighborhood for an interactive graph.',
    tipAction: { label: 'Incidents', href: '/incidents' },
    prerequisites: ['Entities seeded from alerts/incidents'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Filter kind/key.', 'Mark stop for glue entities.', 'Run Neighborhood walk and explore the graph.'],
      },
    ],
  },
  remediate: {
    phaseId: 2,
    route: '/remediate',
    job: 'Analyze code, review findings, approve, and deliver targeted fixes.',
    tipSummary: 'Upload a ZIP or pick an existing project, then follow the six-step workflow.',
    tipAction: { label: 'Downloads', href: '/downloads' },
    prerequisites: ['ZIP or existing project'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Analyze code.', 'Review findings.', 'Generate and preview fixes.', 'Deliver / download bundles.'],
      },
    ],
  },
  agent: {
    phaseId: 5,
    route: '/agent',
    job: 'Run the declared-tool AI security agent with budgets and SEAL gates.',
    tipSummary: 'Start a run (optional incident). ACT steps park in Approvals.',
    tipAction: { label: 'Approvals', href: '/approvals' },
    prerequisites: ['Signed in', 'Optional incident id'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Optionally pick an incident.', 'Start run.', 'Inspect tools timeline and budgets.', 'Approve ACT steps in Approvals.'],
      },
    ],
  },
  approvals: {
    phaseId: 5,
    route: '/approvals',
    job: 'Decide SEAL approvals; block-tier needs a second approver.',
    tipSummary: 'Filter Pending / Approved / … then open a row for exact-args detail and decide.',
    tipAction: { label: 'Agent runs', href: '/agent' },
    prerequisites: ['An ACT request or manual create'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Refresh list.', 'Open pending row.', 'Approve or reject (requester cannot self-approve).', 'Block tier: complete second decide.'],
      },
    ],
  },
  response: {
    phaseId: 6,
    route: '/response',
    job: 'Author playbooks, dry-run safely, and use kill switch for live changes.',
    tipSummary: 'Save a playbook, dry-run first, then review the ledger votes.',
    tipAction: { label: 'Approvals', href: '/approvals' },
    prerequisites: ['Signed in'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Edit playbook JSON.', 'Save.', 'Dry-run and vote agree/disagree.', 'Enable kill switch if needed.'],
      },
      { type: 'honesty', body: 'Dry-run ledger is an eng stub until partner dry-run evidence is filed.' },
    ],
  },
  downloads: {
    phaseId: 2,
    route: '/downloads',
    job: 'Download fix bundles, changelogs, and SBOMs; preview diffs.',
    tipSummary: 'Select a bundle to inspect diffs, then download ZIP / Changelog / SBOM.',
    tipAction: { label: 'Remediate', href: '/remediate' },
    prerequisites: ['At least one delivered bundle'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Refresh bundles.', 'Select a row for diff preview.', 'Download artifacts before expiry.'],
      },
    ],
  },
  audit: {
    phaseId: 0,
    route: '/audit',
    job: 'Browse the hash-chained audit stream and compliance evidence map.',
    tipSummary: 'Filter events, export JSON/CSV, and review control progress meters.',
    tipAction: { label: 'Enterprise', href: '/enterprise' },
    prerequisites: ['Signed in'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Review compliance meters.', 'Filter audit events.', 'Export when needed for review packs.'],
      },
      { type: 'honesty', body: 'Evidence mapping is for review; SPECTRA is not certified or audited.' },
    ],
  },
  enterprise: {
    phaseId: 7,
    route: '/enterprise',
    job: 'Configure domains, SSO, SCIM, residency, and hybrid runners.',
    tipSummary: 'Use status cards for domain / SSO / SCIM / runners, then edit settings below.',
    tipAction: { label: 'Settings', href: '/settings' },
    prerequisites: ['Owner role for most mutations'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Add and verify a domain.', 'Configure SSO (mock or live).', 'Review SCIM and runner readiness.'],
      },
    ],
  },
  settings: {
    phaseId: 2,
    route: '/settings',
    job: 'Tenant billing, SLA, kill switch, and AI policy.',
    tipSummary: 'Adjust kill switch and policies carefully; use Help for each section.',
    tipAction: { label: 'Audit', href: '/audit' },
    prerequisites: ['Signed in'],
    walkthrough: [
      {
        type: 'steps',
        title: 'Walkthrough',
        steps: ['Review billing/SLA.', 'Toggle kill switch only with intent.', 'Save AI policy changes.'],
      },
    ],
  },
};

export function manualForPath(pathname: string): PhaseManualContent | null {
  if (pathname === '/') return MANUALS.posture;
  const key = Object.keys(MANUALS).find((k) => {
    const route = MANUALS[k].route;
    return route !== '/' && pathname.startsWith(route);
  });
  return key ? MANUALS[key] : null;
}
