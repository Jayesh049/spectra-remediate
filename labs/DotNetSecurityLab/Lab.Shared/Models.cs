using Microsoft.EntityFrameworkCore;

namespace Lab.Shared;

public class Product
{
    public int Id { get; set; }
    public string Sku { get; set; } = "";
    public string Name { get; set; } = "";
    public string Category { get; set; } = "";
    public decimal Price { get; set; }
    /// <summary>Only visible to staff. Present so an injection that widens a query has something to leak.</summary>
    public string InternalNotes { get; set; } = "";
}

public class LabUser
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
    public string Role { get; set; } = "user";
}

public class Order
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public string Item { get; set; } = "";
    public decimal Total { get; set; }
}

public class Comment
{
    public int Id { get; set; }
    public string Author { get; set; } = "";
    public string Body { get; set; } = "";
}

public class LabDb : DbContext
{
    public LabDb(DbContextOptions<LabDb> options) : base(options) { }

    public DbSet<Product> Products => Set<Product>();
    public DbSet<LabUser> Users => Set<LabUser>();
    public DbSet<Order> Orders => Set<Order>();
    public DbSet<Comment> Comments => Set<Comment>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Product>().Property(p => p.Price).HasConversion<double>();
        modelBuilder.Entity<Order>().Property(o => o.Total).HasConversion<double>();
    }
}

/// <summary>Deterministic seed so the tests can assert exact rows.</summary>
public static class Seed
{
    public static readonly Product[] Products =
    [
        new() { Id = 1, Sku = "KB-001", Name = "Keyboard", Category = "peripherals", Price = 49.90m, InternalNotes = "supplier: A" },
        new() { Id = 2, Sku = "MS-002", Name = "Mouse", Category = "peripherals", Price = 19.90m, InternalNotes = "supplier: B" },
        new() { Id = 3, Sku = "MN-003", Name = "Monitor", Category = "displays", Price = 199.00m, InternalNotes = "margin 12%" },
        new() { Id = 4, Sku = "CB-004", Name = "Cable", Category = "accessories", Price = 4.50m, InternalNotes = "bulk" },
        new() { Id = 5, Sku = "HS-005", Name = "Headset", Category = "audio", Price = 89.00m, InternalNotes = "recall pending" },
    ];

    public static readonly LabUser[] Users =
    [
        new() { Id = 1, Name = "alice", Role = "user" },
        new() { Id = 2, Name = "bob", Role = "user" },
        new() { Id = 3, Name = "staff", Role = "admin" },
    ];

    public static readonly Order[] Orders =
    [
        new() { Id = 1, OwnerId = 1, Item = "Keyboard", Total = 49.90m },
        new() { Id = 2, OwnerId = 2, Item = "Monitor", Total = 199.00m },
    ];

    public static void Apply(LabDb db)
    {
        try
        {
            db.Database.EnsureCreated();
        }
        catch (Microsoft.Data.Sqlite.SqliteException ex) when (ex.Message.Contains("already exists", StringComparison.OrdinalIgnoreCase))
        {
            // A previous host in this process already created the schema on a shared file.
        }
        if (db.Products.Any()) return;
        db.Products.AddRange(Products.Select(p => new Product { Id = p.Id, Sku = p.Sku, Name = p.Name, Category = p.Category, Price = p.Price, InternalNotes = p.InternalNotes }));
        db.Users.AddRange(Users.Select(u => new LabUser { Id = u.Id, Name = u.Name, Role = u.Role }));
        db.Orders.AddRange(Orders.Select(o => new Order { Id = o.Id, OwnerId = o.OwnerId, Item = o.Item, Total = o.Total }));
        db.SaveChanges();
    }
}

/// <summary>The shape every SQLi endpoint returns, so the tests compare like with like.</summary>
public record ProductView(int Id, string Sku, string Name, string Category, decimal Price)
{
    public static ProductView From(Product p) => new(p.Id, p.Sku, p.Name, p.Category, p.Price);
}

public record OrderView(int Id, int OwnerId, string Item, decimal Total)
{
    public static OrderView From(Order o) => new(o.Id, o.OwnerId, o.Item, o.Total);
}
