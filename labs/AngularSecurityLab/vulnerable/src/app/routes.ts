import { Routes } from '@angular/router';
import { UnsafeComponent } from './unsafe.component';

export const routes: Routes = [
  { path: 'admin', component: UnsafeComponent },
  { path: 'account', component: UnsafeComponent },
];
