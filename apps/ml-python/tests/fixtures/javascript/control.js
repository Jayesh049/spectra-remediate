function seq(a) {
  const x = a + 1;
  log(x);
  return x;
}

function ifElse(a, b) {
  if (a) {
    one();
  } else if (b) {
    two();
  } else {
    three();
  }
  done();
}

function loops(n) {
  let i = 0;
  while (i < n) {
    if (i === 3) {
      continue;
    }
    if (i === 7) {
      break;
    }
    i++;
  }
  return i;
}

function forLoops(items) {
  for (let i = 0; i < items.length; i++) {
    use(items[i]);
  }
  for (const item of items) {
    use(item);
  }
  do {
    items.pop();
  } while (items.length > 0);
}

function labeled(grid) {
  outer: for (const row of grid) {
    for (const cell of row) {
      if (cell) {
        break outer;
      }
    }
  }
  return grid;
}

function sw(x) {
  switch (x) {
    case 1:
      a();
    case 2:
      b();
      break;
    default:
      c();
  }
  return x;
}

function guarded(path) {
  try {
    const data = read(path);
    return parse(data);
  } catch (err) {
    report(err);
  } finally {
    close(path);
  }
  return null;
}

function thrower(x) {
  if (!x) {
    throw new Error("missing");
  }
  return x;
  cleanup();
}

function outer() {
  const inner = (v) => {
    return v * 2;
  };
  return inner(2);
}
