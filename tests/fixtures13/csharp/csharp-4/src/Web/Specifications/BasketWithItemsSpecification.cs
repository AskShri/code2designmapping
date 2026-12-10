using Ardalis.Specification;
using Web.Entities;

namespace Web.Specifications;

public sealed class BasketWithItemsSpecification : Specification<Basket>, ISingleResultSpecification<Basket>
{
    public BasketWithItemsSpecification(string buyerId)
    {
        Query
            .Where(b => b.BuyerId == buyerId)
            .Include(b => b.Items)
            .ThenInclude(i => i.CatalogItem);
    }
}
