using Lab.Shared;
using Microsoft.AspNetCore.Mvc;

namespace Lab.Vulnerable.Controllers;

[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly LabDb _db;
    public OrdersController(LabDb db) => _db = db;

    [HttpGet("{id:int}")]
    public IActionResult Get(int id)
    {
        var row = _db.Orders.FirstOrDefault(o => o.Id == id);
        return row is null ? NotFound() : Ok(OrderView.From(row));
    }

    [HttpPost]
    public IActionResult Create(Order order)
    {
        // Over-posts OwnerId (and any other bound field). Id is left to the store so an
        // explicit identity value does not collide with SQLite's generated key.
        var row = new Order { OwnerId = order.OwnerId, Item = order.Item, Total = order.Total };
        _db.Orders.Add(row);
        _db.SaveChanges();
        return Ok(OrderView.From(row));
    }
}
