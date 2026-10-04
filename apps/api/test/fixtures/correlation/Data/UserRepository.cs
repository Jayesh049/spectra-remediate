using System.Collections.Generic;
using System.Linq;
using Microsoft.EntityFrameworkCore;

namespace Layered.Data
{
    public class User
    {
        public int Id { get; set; }
        public string Name { get; set; } = "";
    }

    public class ShopDb : DbContext
    {
        public ShopDb(DbContextOptions<ShopDb> options) : base(options) { }
        public DbSet<User> Users => Set<User>();
    }

    public interface IUserRepository
    {
        IReadOnlyList<User> FindByName(string name);
        User? FindById(int id);
    }

    public class UserRepository : IUserRepository
    {
        private readonly ShopDb _db;

        public UserRepository(ShopDb db) => _db = db;

        public IReadOnlyList<User> FindByName(string name)
        {
            // ruleid: aise.csharp.sqli.tainted-sql-string
            return _db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = '" + name + "'").ToList();
        }

        public User? FindById(int id)
        {
            // ok: aise.csharp.sqli.tainted-sql-string
            return _db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Id = {id}").FirstOrDefault();
        }
    }

    public class Maintenance
    {
        private readonly ShopDb _db;

        public Maintenance(ShopDb db) => _db = db;

        /// <summary>Not called from any route: a sink nobody can reach through HTTP.</summary>
        public int Purge(string table)
        {
            // ruleid: aise.csharp.sqli.tainted-sql-string
            return _db.Database.ExecuteSqlRaw("DELETE FROM " + table);
        }
    }
}
