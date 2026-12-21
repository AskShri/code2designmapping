namespace Shop.Models;
public class Customer
{
    public int Id { get; set; }
    public List<Order> Orders { get; set; } = new();
}
public class Product
{
    public int Id { get; set; }
}
public class OrderItem
{
    public int Id { get; set; }
    public Product Product { get; set; }
}
public class Order
{
    private List<OrderItem> _items = new();
    public int Id { get; set; }
    public Customer Customer { get; set; }
    public virtual IEnumerable<OrderItem> Items=>_items;
    public decimal Total => 0m;
}
