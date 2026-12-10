namespace Shop.Models;

public class Customer
{
    public int Id { get; set; }
    public string Email { get; set; }
}

public class Product
{
    public int Id { get; set; }
    public string Name { get; set; }
}

public class OrderItem
{
    public int Id { get; set; }
    public Product Product { get; set; }
    public int Units { get; set; }
}

public class Order
{
    private readonly List<OrderItem> _orderItems = new();

    public int Id { get; set; }
    public string Status { get; set; }
    public Customer Customer { get; set; }
    public IReadOnlyCollection<OrderItem> OrderItems => _orderItems.AsReadOnly();
}
