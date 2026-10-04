import { Component } from '@angular/core';
import { ActivatedRoute } from '@angular/router';

@Component({
  selector: 'lab-safe',
  template: '<div>{{ text }}</div><a [href]="link">open</a>',
})
export class SafeComponent {
  text = '';
  link = '/home';

  constructor(route: ActivatedRoute) {
    this.text = route.snapshot.queryParamMap.get('q') ?? '';
  }
}
