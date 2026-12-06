/**
 * EDGEMAP (Phase 3 / WP-3.1–3.3 blueprint 03): exposure from deployment artifacts.
 * Runtime traffic may only raise exposure; contradictory artifacts → unknown + evidence.
 */
export type EdgemapVerdictKind = 'exposed' | 'internal' | 'not_deployed' | 'unknown';

export interface EdgemapVerdict {
  kind: EdgemapVerdictKind;
  confidence: number;
  evidence: string[];
}

export interface DiscoveredRoute {
  method: string;
  path: string;
  handlerHint?: string;
  authHint: 'required' | 'optional' | 'none' | 'unknown';
  file: string;
  line?: number;
}

export interface OpenApiDrift {
  kind: 'undocumented' | 'stale' | 'method_mismatch' | 'auth_mismatch';
  method: string;
  path: string;
  detail: string;
}

type ElementKind = 'listener' | 'publisher' | 'guard' | 'router';

interface GraphElement {
  kind: ElementKind;
  file: string;
  detail: string;
  hopConfidence: number;
  publicHint?: boolean;
}

function linesOf(text: string): string[] {
  return text.split(/\r?\n/);
}

function scorePublicCidr(text: string): boolean {
  return /0\.0\.0\.0\/0|::\/0|"0\.0\.0\.0"|'\*'|"\*"/i.test(text);
}

function isDockerfile(path: string): boolean {
  const lower = path.replace(/\\/g, '/').toLowerCase();
  return /(^|\/)dockerfile(\.|$)/i.test(lower) || /\/dockerfile$/i.test(lower);
}

function parseArtifactElements(files: Readonly<Record<string, string>>): GraphElement[] {
  const elements: GraphElement[] = [];

  for (const [path, body] of Object.entries(files)) {
    const lower = path.replace(/\\/g, '/').toLowerCase();
    const text = body ?? '';

    if (isDockerfile(lower)) {
      for (const line of linesOf(text)) {
        const m = line.match(/^\s*EXPOSE\s+(\d+)/i);
        if (m) {
          const port = m[1];
          const publicPort = port === '80' || port === '443' || port === '8080';
          elements.push({
            kind: 'listener',
            file: path,
            detail: `EXPOSE ${port}`,
            hopConfidence: publicPort ? 0.7 : 0.5,
            publicHint: publicPort,
          });
        }
      }
    }

    if (/docker-compose|compose\.ya?ml$/i.test(lower)) {
      if (/ports:\s*\n\s*-\s*["']?\d+:\d+/i.test(text) || /-\s*["']?(80|443|8080):\d+/i.test(text)) {
        elements.push({
          kind: 'publisher',
          file: path,
          detail: 'published host ports',
          hopConfidence: 0.75,
          publicHint: true,
        });
      }
      if (/network_mode:\s*host/i.test(text)) {
        elements.push({
          kind: 'publisher',
          file: path,
          detail: 'network_mode host',
          hopConfidence: 0.8,
          publicHint: true,
        });
      }
      if (/ports:/i.test(text) && !/80|443|8080/i.test(text)) {
        elements.push({
          kind: 'listener',
          file: path,
          detail: 'compose ports (non-default)',
          hopConfidence: 0.5,
          publicHint: false,
        });
      }
    }

    if (/\.ya?ml$/i.test(lower) && /(kind:\s*Ingress|apiVersion:\s*networking\.k8s\.io)/i.test(text)) {
      elements.push({
        kind: 'publisher',
        file: path,
        detail: 'Kubernetes Ingress',
        hopConfidence: 0.95,
        publicHint: true,
      });
      const pathMatch = text.match(/path:\s*['"]?([^\s'"]+)/i);
      if (pathMatch) {
        elements.push({
          kind: 'router',
          file: path,
          detail: `Ingress path ${pathMatch[1]}`,
          hopConfidence: 0.95,
        });
      }
      if (/nginx\.ingress\.kubernetes\.io\/auth|cert-manager|oauth2-proxy/i.test(text)) {
        elements.push({
          kind: 'guard',
          file: path,
          detail: 'ingress auth annotation',
          hopConfidence: 0.9,
        });
      }
    }

    if (/\.ya?ml$/i.test(lower) && /kind:\s*Service/i.test(text) && /type:\s*LoadBalancer|type:\s*NodePort/i.test(text)) {
      elements.push({
        kind: 'publisher',
        file: path,
        detail: 'Kubernetes Service LoadBalancer/NodePort',
        hopConfidence: 0.85,
        publicHint: true,
      });
    }

    if (/\.ya?ml$/i.test(lower) && /kind:\s*Service/i.test(text) && /type:\s*ClusterIP/i.test(text)) {
      elements.push({
        kind: 'listener',
        file: path,
        detail: 'Kubernetes Service ClusterIP',
        hopConfidence: 0.7,
        publicHint: false,
      });
    }

    if (/\.tf$/i.test(lower)) {
      if (scorePublicCidr(text) || /aws_lb|google_compute_global_forwarding_rule|azurerm_public_ip/i.test(text)) {
        elements.push({
          kind: 'publisher',
          file: path,
          detail: 'public cloud publish',
          hopConfidence: 0.85,
          publicHint: true,
        });
      }
      if (/vpn|private_subnet|internal\s*=\s*true/i.test(text)) {
        elements.push({
          kind: 'guard',
          file: path,
          detail: 'internal / VPN hint',
          hopConfidence: 0.8,
        });
      }
      if (/aws_security_group|google_compute_firewall|azurerm_network_security/i.test(text)) {
        elements.push({
          kind: scorePublicCidr(text) ? 'publisher' : 'guard',
          file: path,
          detail: 'cloud security group / firewall',
          hopConfidence: 0.7,
          publicHint: scorePublicCidr(text),
        });
      }
    }

    if (/nginx.*\.conf$/i.test(lower) || /\/nginx\.conf$/i.test(lower)) {
      if (/listen\s+80|listen\s+443|server_name\s+_/i.test(text)) {
        elements.push({
          kind: 'publisher',
          file: path,
          detail: 'nginx public listen',
          hopConfidence: 0.8,
          publicHint: true,
        });
      }
      for (const line of linesOf(text)) {
        const loc = line.match(/location\s+([^\s{]+)/i);
        if (loc) {
          elements.push({
            kind: 'router',
            file: path,
            detail: `nginx location ${loc[1]}`,
            hopConfidence: 0.7,
          });
        }
      }
      if (/auth_basic|auth_request|allow\s+10\.|deny\s+all/i.test(text)) {
        elements.push({
          kind: 'guard',
          file: path,
          detail: 'nginx guard',
          hopConfidence: 0.85,
        });
      }
    }

    if (/web\.config$/i.test(lower) && /bindingInformation|iis/i.test(text)) {
      elements.push({
        kind: 'publisher',
        file: path,
        detail: 'IIS binding',
        hopConfidence: 0.75,
        publicHint: true,
      });
    }
  }

  return elements;
}

/** Parse Dockerfile / compose / k8s / terraform / nginx snippets for exposure clues. */
export function edgemapFromFiles(files: Readonly<Record<string, string>>): EdgemapVerdict {
  const elements = parseArtifactElements(files);
  const evidence = elements.map((e) => `${e.file}: ${e.detail}`);
  const hasDeployArtifact = elements.length > 0;
  const publishers = elements.filter((e) => e.kind === 'publisher' && e.publicHint);
  const listeners = elements.filter((e) => e.kind === 'listener');
  const guards = elements.filter((e) => e.kind === 'guard');
  const hasSourceRoutes = discoverRoutes(files).length > 0;

  if (!hasDeployArtifact) {
    if (hasSourceRoutes) {
      return {
        kind: 'not_deployed',
        confidence: 0.55,
        evidence: ['routes discovered in source but no Dockerfile/compose/k8s/terraform/nginx deploy artifacts'],
      };
    }
    return {
      kind: 'unknown',
      confidence: 0.2,
      evidence: ['no Dockerfile/compose/k8s/terraform/nginx artifacts found'],
    };
  }

  const publicPublisher = publishers.length > 0 || listeners.some((l) => l.publicHint);
  const hasGuard = guards.length > 0;

  if (publicPublisher && hasGuard) {
    return {
      kind: 'unknown',
      confidence: 0.45,
      evidence: [...evidence, 'publisher and guard both present — contradictory without path-level graph'],
    };
  }

  if (publicPublisher) {
    // Confidence = weakest hop on strongest path (explicit Ingress 0.95 … default port 0.5).
    const pathHops = [...publishers, ...listeners.filter((l) => l.publicHint)];
    const strongest = Math.max(...pathHops.map((h) => h.hopConfidence), 0.5);
    const weakestOnStrongest = Math.min(
      ...pathHops.filter((h) => h.hopConfidence >= strongest - 0.15).map((h) => h.hopConfidence),
      strongest,
    );
    return { kind: 'exposed', confidence: weakestOnStrongest, evidence };
  }

  if (listeners.length > 0 || elements.some((e) => e.kind === 'router')) {
    return {
      kind: 'internal',
      confidence: Math.max(...elements.map((e) => e.hopConfidence), 0.6),
      evidence: evidence.length ? evidence : ['deploy artifacts present without a public publisher'],
    };
  }

  return {
    kind: 'not_deployed',
    confidence: 0.5,
    evidence: [...evidence, 'deploy files present but no listener/publisher for a service'],
  };
}

function authHintFromContext(nearby: string, line: string): DiscoveredRoute['authHint'] {
  if (/authenticate|requireAuth|ensureLoggedIn|authorize|@login_required|HTTPBearer|Security\(|Depends\(|\[Authorize|@UseGuards|@AuthGuard|login_required|PermissionRequiredMixin/i.test(
    `${nearby}\n${line}`,
  )) {
    return 'required';
  }
  if (/allowAnonymous|AllowAnonymous|PUBLIC|skipAuth|auth:\s*false/i.test(`${nearby}\n${line}`)) {
    return 'none';
  }
  return 'unknown';
}

/** Route discovery from common framework source (WP-3.1). Conservative: unknown auth when unclear. */
export function discoverRoutes(files: Readonly<Record<string, string>>): DiscoveredRoute[] {
  const out: DiscoveredRoute[] = [];

  for (const [file, body] of Object.entries(files)) {
    const lower = file.replace(/\\/g, '/').toLowerCase();
    if (!/\.(js|jsx|ts|tsx|py|go|cs)$/i.test(lower)) continue;
    const lines = linesOf(body ?? '');

    // NestJS: @Controller('prefix') + @Get/@Post …
    let nestPrefix = '';
    lines.forEach((line, idx) => {
      const ctrl = line.match(/@Controller\(\s*['"`]([^'"`]*)['"`]\s*\)/);
      if (ctrl) nestPrefix = ctrl[1].startsWith('/') ? ctrl[1] : `/${ctrl[1]}`;

      const nest = line.match(/@(Get|Post|Put|Patch|Delete|Options|Head|All)\(\s*['"`]?([^'"`)]*)['"`]?\s*\)/i);
      if (nest && /@(Get|Post|Put|Patch|Delete|Options|Head|All)\(/i.test(line)) {
        const seg = (nest[2] || '').trim();
        const pathPart = seg ? (seg.startsWith('/') ? seg : `/${seg}`) : '';
        const full = `${nestPrefix.replace(/\/$/, '')}${pathPart}` || '/';
        const nearby = lines.slice(Math.max(0, idx - 8), idx + 3).join('\n');
        out.push({
          method: nest[1].toUpperCase(),
          path: full.replace(/\/{2,}/g, '/'),
          file,
          line: idx + 1,
          authHint: authHintFromContext(nearby, line),
        });
      }
    });

    lines.forEach((line, idx) => {
      // Express / Fastify / Nest-ish
      let m = line.match(
        /\b(?:app|router|server)\.(get|post|put|patch|delete|all|options|head)\(\s*['"`]([^'"`]+)['"`]/i,
      );
      if (m) {
        out.push({
          method: m[1].toUpperCase(),
          path: m[2],
          file,
          line: idx + 1,
          authHint: authHintFromContext(line, line),
        });
        return;
      }

      // Flask / FastAPI
      m = line.match(/@(?:app|router|bp|blueprint)\.(get|post|put|patch|delete|route)\(\s*['"]([^'"]+)['"]/i);
      if (m) {
        const nearby = lines.slice(Math.max(0, idx - 3), idx + 4).join('\n');
        const method = m[1].toLowerCase() === 'route'
          ? (nearby.match(/methods\s*=\s*\[['\"](\w+)/i)?.[1] ?? 'GET')
          : m[1];
        out.push({
          method: method.toUpperCase(),
          path: m[2],
          file,
          line: idx + 1,
          authHint: authHintFromContext(nearby, line),
        });
        return;
      }

      // Django urlpatterns path(...)
      m = line.match(/\b(?:path|re_path|url)\(\s*r?['"]([^'"]+)['"]/);
      if (m && /\.py$/i.test(lower)) {
        const nearby = lines.slice(Math.max(0, idx - 2), idx + 3).join('\n');
        const pathRaw = m[1].startsWith('^') ? m[1].replace(/^\^/, '').replace(/\$$/, '') : m[1];
        const path = pathRaw.startsWith('/') ? pathRaw : `/${pathRaw}`;
        out.push({
          method: 'GET',
          path: path.replace(/\/$/, '') || '/',
          file,
          line: idx + 1,
          authHint: authHintFromContext(nearby, line),
        });
        return;
      }

      // ASP.NET attribute routes
      m = line.match(/\[Http(Get|Post|Put|Patch|Delete)(?:\(([^)]*)\))?\]/i);
      if (m) {
        const routeLine = lines.slice(idx, idx + 3).join(' ');
        const pathMatch = routeLine.match(/["'](\/[^"']+)["']/);
        const nearby = lines.slice(Math.max(0, idx - 5), idx + 1).join('\n');
        out.push({
          method: m[1].toUpperCase(),
          path: pathMatch?.[1] ?? '/',
          file,
          line: idx + 1,
          authHint: authHintFromContext(nearby, line),
        });
        return;
      }

      // ASP.NET minimal APIs
      m = line.match(/\bMap(Get|Post|Put|Patch|Delete)\(\s*["']([^"']+)["']/i);
      if (m) {
        out.push({
          method: m[1].toUpperCase(),
          path: m[2],
          file,
          line: idx + 1,
          authHint: authHintFromContext(lines.slice(Math.max(0, idx - 2), idx + 3).join('\n'), line),
        });
      }
    });
  }

  return out;
}

function normalizePathTemplate(p: string): string {
  return p.replace(/\{[^}]+\}/g, '{}').replace(/:([A-Za-z_][\w]*)/g, '{}');
}

/** Compare discovered routes to an OpenAPI paths object (WP-3.2). */
export function openApiDrift(
  discovered: readonly DiscoveredRoute[],
  document: { paths?: Record<string, Record<string, unknown>> } | null | undefined,
): OpenApiDrift[] {
  const paths = document?.paths ?? {};
  const documented = new Map<string, Set<string>>();
  for (const [p, methods] of Object.entries(paths)) {
    const key = normalizePathTemplate(p);
    if (!documented.has(key)) documented.set(key, new Set());
    for (const method of Object.keys(methods ?? {})) {
      if (method.startsWith('x-') || method === 'parameters') continue;
      documented.get(key)!.add(method.toUpperCase());
    }
  }

  const drift: OpenApiDrift[] = [];
  const seenKeys = new Set<string>();

  for (const r of discovered) {
    const pathKey = normalizePathTemplate(r.path);
    const methodKey = `${r.method} ${pathKey}`;
    seenKeys.add(methodKey);
    const methods = documented.get(pathKey);
    if (!methods) {
      drift.push({
        kind: 'undocumented',
        method: r.method,
        path: r.path,
        detail: `in ${r.file}${r.line ? `:${r.line}` : ''} but missing from OpenAPI`,
      });
      continue;
    }
    if (!methods.has(r.method)) {
      drift.push({
        kind: 'method_mismatch',
        method: r.method,
        path: r.path,
        detail: `source has ${r.method} but OpenAPI lists [${[...methods].join(', ')}]`,
      });
      continue;
    }

    // Auth annotation mismatch when source requires auth but OpenAPI op has no security.
    const op = (paths[r.path] ?? paths[pathKey] ?? {})[r.method.toLowerCase()] as
      | { security?: unknown[]; 'x-spectra-auth'?: string }
      | undefined;
    const openApiAuth =
      op && Array.isArray(op.security)
        ? op.security.length > 0
          ? 'required'
          : 'none'
        : op && typeof op['x-spectra-auth'] === 'string'
          ? op['x-spectra-auth']
          : 'unknown';
    if (r.authHint === 'required' && openApiAuth === 'none') {
      drift.push({
        kind: 'auth_mismatch',
        method: r.method,
        path: r.path,
        detail: 'source requires auth but OpenAPI documents no security',
      });
    }
  }

  for (const [pathKey, methods] of documented) {
    for (const method of methods) {
      const key = `${method} ${pathKey}`;
      if (seenKeys.has(key)) continue;
      // Prefer stale when no discovered path matches; method_mismatch already covers path hits.
      const pathHit = discovered.some((r) => normalizePathTemplate(r.path) === pathKey);
      if (pathHit) continue;
      drift.push({
        kind: 'stale',
        method,
        path: pathKey,
        detail: 'documented in OpenAPI but not found in source discovery',
      });
    }
  }

  return drift;
}

/** Raise exposure when runtime has observed internet traffic (monotone rule). */
export function raiseExposureWithTraffic(
  staticVerdict: EdgemapVerdict,
  seenFromInternet: boolean,
): { verdict: EdgemapVerdict; drift?: { detail: string } } {
  if (!seenFromInternet) return { verdict: staticVerdict };
  if (staticVerdict.kind === 'internal' || staticVerdict.kind === 'not_deployed') {
    return {
      verdict: {
        kind: 'exposed',
        confidence: 1,
        evidence: [...staticVerdict.evidence, 'runtime traffic observed from the internet'],
      },
      drift: { detail: `static ${staticVerdict.kind} raised to exposed by runtime` },
    };
  }
  return {
    verdict: {
      ...staticVerdict,
      kind: 'exposed',
      confidence: Math.max(staticVerdict.confidence, 1),
      evidence: [...staticVerdict.evidence, 'runtime traffic observed from the internet'],
    },
  };
}
