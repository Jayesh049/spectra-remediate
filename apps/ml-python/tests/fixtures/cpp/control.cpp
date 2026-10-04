class Store {
 public:
  int size() const {
    return count_;
  }
};

int total(const std::vector<int>& xs) {
  int sum = 0;
  for (auto x : xs) {
    sum += x;
  }
  return sum;
}

int safe(Store& s) {
  try {
    return s.size();
  } catch (const std::exception& e) {
    report(e);
  } catch (...) {
    throw;
  }
  return -1;
}

int apply(int v) {
  auto twice = [](int y) { return y * 2; };
  if (int w = twice(v); w > 10) {
    return w;
  }
  throw std::runtime_error("small");
}
