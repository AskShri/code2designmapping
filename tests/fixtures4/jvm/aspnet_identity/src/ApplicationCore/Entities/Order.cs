namespace Shop.ApplicationCore.Entities;

public class Order
{
    public int Id { get; set; }
    public string BuyerId { get; set; }
    public string ShipToAddress { get; set; }
}
