namespace Web.Entities;

public class Basket
{
    public int Id { get; set; }
    public string BuyerId { get; set; }
    public List<BasketItem> Items { get; set; } = new();
}

public class BasketItem
{
    public int Id { get; set; }
    public int CatalogItemId { get; set; }
    public CatalogItem CatalogItem { get; set; }
    public int Quantity { get; set; }
}

public class CatalogItem
{
    public int Id { get; set; }
    public string Name { get; set; }
    public decimal Price { get; set; }
}
