export * from './types';
export * from './base';
export * from './registry';
export * from './enrich';
export * from './helpers';
export * from './sqlInjection';
export * from './xss';
export * from './authentication';
export * from './authorization';
export * from './idor';
export * from './ssrf';
export * from './fileUpload';
export * from './pathTraversal';
export * from './csrf';
export * from './jwt';
export * from './cors';
export * from './apiSecurity';
export * from './securityHeader';
export * from './dotnetConfig';
export * from './dependency';
export * from './angular';

import { AnalyzerRegistry, setDefaultRegistry } from './registry';
import { SqlInjectionAnalyzer } from './sqlInjection';
import { XssAnalyzer } from './xss';
import { AuthenticationAnalyzer } from './authentication';
import { AuthorizationAnalyzer } from './authorization';
import { IdorAnalyzer } from './idor';
import { SsrfAnalyzer } from './ssrf';
import { FileUploadAnalyzer } from './fileUpload';
import { PathTraversalAnalyzer } from './pathTraversal';
import { CsrfAnalyzer } from './csrf';
import { JwtAnalyzer } from './jwt';
import { CorsAnalyzer } from './cors';
import { ApiSecurityAnalyzer } from './apiSecurity';
import { SecurityHeaderAnalyzer } from './securityHeader';
import { DotNetConfigAnalyzer } from './dotnetConfig';
import { DependencyAnalyzer } from './dependency';
import { AngularAnalyzer } from './angular';

/** The analyzers SPECTRA ships with, in priority order. A new weakness class is one file plus one line here. */
export function buildDefaultRegistry(): AnalyzerRegistry {
  return new AnalyzerRegistry()
    .register(new SqlInjectionAnalyzer())
    .register(new XssAnalyzer())
    .register(new AuthenticationAnalyzer())
    .register(new AuthorizationAnalyzer())
    .register(new IdorAnalyzer())
    .register(new SsrfAnalyzer())
    .register(new FileUploadAnalyzer())
    .register(new PathTraversalAnalyzer())
    .register(new CsrfAnalyzer())
    .register(new JwtAnalyzer())
    .register(new CorsAnalyzer())
    .register(new ApiSecurityAnalyzer())
    .register(new SecurityHeaderAnalyzer())
    .register(new DotNetConfigAnalyzer())
    .register(new DependencyAnalyzer())
    .register(new AngularAnalyzer());
}

/** Install the built-in analyzers as the process default. Called once at startup; tests pass their own. */
export function registerDefaultAnalyzers(): AnalyzerRegistry {
  const registry = buildDefaultRegistry();
  setDefaultRegistry(registry);
  return registry;
}
