using Microsoft.EntityFrameworkCore;
using Shop.Models;

namespace Shop.Data;

public static class QueryExtensions
{
    public static IQueryable<Order> WithDetails(this DbSet<Order> orders) =>
        orders.Include(o => o.OrderItems).ThenInclude(i => i.Product);

    public static IQueryable<Order> WithDetails(this DbSet<Order> orders, bool customer) =>
        orders.Include(o => o.Customer);
}

public static class CustomerQueryExtensions
{
    public static IQueryable<Customer> WithDetails(this DbSet<Customer> customers) => customers.AsNoTracking();
}
