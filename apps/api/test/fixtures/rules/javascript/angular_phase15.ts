// Phase 15 Angular rules: source maps, javascript: URLs, environment secrets, unguarded routes.
import { Routes } from '@angular/router';

export const productionConfig = {
  production: true,
  optimization: true,
  // ruleid: aise.javascript.angular.source-maps-enabled
  sourceMap: true,
};

export const productionConfigSafe = {
  production: true,
  optimization: true,
  // ok: aise.javascript.angular.source-maps-enabled
  sourceMap: false,
};

export class UnsafeLinkComponent {
  href: string;
  constructor() {
    // ruleid: aise.javascript.angular.unsafe-url
    this.href = 'javascript:alert(1)';
    // ok: aise.javascript.angular.unsafe-url
    this.href = 'https://app.example.test/home';
  }
}

export const environment = {
  production: false,
  // ruleid: aise.javascript.angular.env-secret
  apiKey: 'sk_live_notarealtoken',
  // ok: aise.javascript.angular.env-secret
  publicClientId: 'browser-visible-client-id',
};

export const unguarded: Routes = [
  // ruleid: aise.javascript.angular.missing-route-guard
  { path: 'admin', component: UnsafeLinkComponent },
];
