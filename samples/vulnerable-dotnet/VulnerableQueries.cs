using Microsoft.EntityFrameworkCore;

public class AppDb : DbContext
{
    public AppDb(DbContextOptions<AppDb> options) : base(options) { }
    public DbSet<User> Users => Set<User>();
}

public class User
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
}

public static class VulnerableQueries
{
    // INTENTIONALLY VULNERABLE — SQL injection via FromSqlRaw
    public static List<User> FindByName(AppDb db, string name)
    {
        return db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = '" + name + "'").ToList();
    }
}
