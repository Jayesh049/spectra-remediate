class Control {
  Control() {
    super();
  }

  int branches(int a) {
    if (a > 0) {
      return 1;
    } else if (a < 0) {
      return -1;
    }
    return 0;
  }

  int loops(int[] xs) {
    int total = 0;
    outer:
    for (int i = 0; i < xs.length; i++) {
      for (int x : xs) {
        if (x < 0) continue outer;
        total += x;
      }
    }
    do {
      total--;
    } while (total > 100);
    return total;
  }

  void switches(int x) {
    switch (x) {
      case 1:
        a();
      case 2:
        b();
        break;
      default:
        c();
    }
    switch (x) {
      case 1 -> a();
      default -> b();
    }
  }

  String read(String path) {
    try (Reader r = open(path)) {
      return r.read();
    } catch (IOException e) {
      throw new IllegalStateException(e);
    } finally {
      log(path);
    }
  }

  void guarded(Object lock) {
    synchronized (lock) {
      touch();
    }
    Runnable task = () -> {
      touch();
    };
  }
}
