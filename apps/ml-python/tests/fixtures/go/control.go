package control

func Branches(x int) int {
	if y := x * 2; y > 10 {
		return y
	} else if x < 0 {
		return -x
	}
	return x
}

func Loops(xs []int) int {
	total := 0
	for i := 0; i < len(xs); i++ {
		total += xs[i]
	}
	for _, x := range xs {
		if x == 0 {
			continue
		}
		total -= x
	}
	for total > 100 {
		total /= 2
	}
outer:
	for {
		for {
			break outer
		}
	}
	return total
}

func Switches(x int, v interface{}, ch chan int) {
	switch x {
	case 1:
		one()
		fallthrough
	case 2:
		two()
	}
	switch t := v.(type) {
	case int:
		use(t)
	default:
		other()
	}
	select {
	case n := <-ch:
		use(n)
	}
}

func (s *Server) Close() {
	defer s.unlock()
	goto done
done:
	s.stop()
}
