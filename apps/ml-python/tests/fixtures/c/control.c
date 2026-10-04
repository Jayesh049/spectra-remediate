int sum(int *xs, int n) {
  int total = 0;
  for (int i = 0; i < n; i++) {
    if (xs[i] < 0) {
      continue;
    }
    total += xs[i];
  }
  return total;
}

int find(int *xs, int n, int target) {
  int i = 0;
  while (i < n) {
    if (xs[i] == target) {
      goto found;
    }
    i++;
  }
  return -1;
found:
  return i;
}

void classify(int x) {
  switch (x) {
    case 0:
      zero();
    case 1:
      small();
      break;
    default:
      big();
      break;
  }
  do {
    x--;
  } while (x > 0);
}

int early(int x) {
  if (x) {
    return 1;
  } else {
    return 0;
  }
  unreachable();
}
