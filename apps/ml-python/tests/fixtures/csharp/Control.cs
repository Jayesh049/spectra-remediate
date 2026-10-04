class Control
{
    int Branches(int a)
    {
        if (a > 0)
        {
            return 1;
        }
        else
        {
            return 2;
        }
    }

    void Each(List<int> xs)
    {
        foreach (var x in xs)
        {
            if (x == 0) continue;
            Use(x);
        }
    }

    void Switches(int x)
    {
        switch (x)
        {
            case 1:
                A();
                goto case 2;
            case 2:
                B();
                break;
            default:
                goto done;
        }
        C();
    done:
        D();
    }

    void Guarded(string path)
    {
        try
        {
            Read(path);
        }
        catch (IOException e) when (e.HResult != 0)
        {
            Log(e);
        }
        finally
        {
            Close(path);
        }
        using (var r = Open(path))
        {
            r.Flush();
        }
        lock (this)
        {
            Touch();
        }
    }

    IEnumerable<int> Numbers(bool empty)
    {
        if (empty) yield break;
        yield return 1;
    }

    int Twice(int v) => v * 2;

    int Outer()
    {
        int Local(int q)
        {
            return q;
        }
        return Local(3);
    }
}
