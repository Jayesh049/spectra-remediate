def branches(a, b):
    if a:
        one()
    elif b:
        two()
    else:
        three()
    return a


def loops(items):
    for item in items:
        if item is None:
            continue
        if item < 0:
            break
        use(item)
    else:
        finished()
    while items:
        items.pop()
    return items


def handled(path):
    try:
        data = read(path)
    except OSError as err:
        log(err)
        raise
    else:
        parse(data)
    finally:
        close(path)
    return data


def matcher(command):
    match command:
        case "go":
            go()
        case "stop":
            stop()
    with lock:
        commit()


class Service:
    def __init__(self, repo):
        self.repo = repo

    def fetch(self, key):
        return self.repo.get(key)
        self.unused()


scale = lambda v: v * 3
