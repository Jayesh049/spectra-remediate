// The same admin path with a guard: the missing-route-guard rule must stay quiet.
import { Routes } from '@angular/router';

export const guarded: Routes = [
  // ok: aise.javascript.angular.missing-route-guard
  { path: 'admin', canActivate: [() => true], component: class {} },
];
