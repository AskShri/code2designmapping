using MediatR;
using Shop.ApplicationCore.Entities;

namespace Shop.Web.Features.MyOrders;

public class GetMyOrders : IRequest<IEnumerable<Order>>
{
    public string UserName { get; set; }
    public GetMyOrders(string userName) { UserName = userName; }
}
