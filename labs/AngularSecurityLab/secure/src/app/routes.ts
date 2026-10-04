import { inject } from '@angular/core';
import { CanActivateFn, Router, Routes } from '@angular/router';
import { SafeComponent } from './safe.component';

const signedIn: CanActivateFn = () => {
  const router = inject(Router);
  return sessionStorage.getItem('session') ? true : router.parseUrl('/login');
};

export const routes: Routes = [
  { path: 'admin', component: SafeComponent, canActivate: [signedIn] },
  { path: 'account', component: SafeComponent, canActivate: [signedIn] },
];
