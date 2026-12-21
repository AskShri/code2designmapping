using MediatR;
using Shop.ApplicationCore.Entities;

namespace Shop.Web.Features.MyOrders;

public class GetMyOrdersHandler : IRequestHandler<GetMyOrders, IEnumerable<Order>>
{
    private readonly IReadRepository<Order> _orderRepository;

    public GetMyOrdersHandler(IReadRepository<Order> orderRepository)
    {
        _orderRepository = orderRepository;
    }

    public async Task<IEnumerable<Order>> Handle(GetMyOrders request, CancellationToken cancellationToken)
    {
        return await _orderRepository.ListAsync(cancellationToken);
    }
}
