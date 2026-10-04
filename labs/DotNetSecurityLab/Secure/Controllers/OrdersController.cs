using System.Security.Claims;
using Lab.Shared;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Lab.Secure.Controllers;

[Authorize]
[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly LabDb _db;
    public OrdersController(LabDb db) => _db = db;

    [HttpGet("{id:int}")]
    public IActionResult Get(int id)
    {
        var self = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "0");
        var row = _db.Orders.FirstOrDefault(o => o.Id == id && o.OwnerId == self);
        return row is null ? NotFound() : Ok(OrderView.From(row));
    }

    public sealed record OrderDraft(string Item, decimal Total);

    [HttpPost]
    public IActionResult Create(OrderDraft draft)
    {
        var self = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "0");
        var order = new Order { OwnerId = self, Item = draft.Item, Total = draft.Total };
        _db.Orders.Add(order);
        _db.SaveChanges();
        return Ok(OrderView.From(order));
    }
}
