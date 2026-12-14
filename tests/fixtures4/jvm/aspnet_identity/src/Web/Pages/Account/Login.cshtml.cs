using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Shop.ApplicationCore.Entities;
using Shop.Infrastructure.Identity;

namespace Shop.Web.Pages.Account;

public class LoginModel : PageModel
{
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly IRepository<Basket> _basketRepository;

    public LoginModel(SignInManager<ApplicationUser> signInManager, IRepository<Basket> basketRepository)
    {
        _signInManager = signInManager;
        _basketRepository = basketRepository;
    }

    public async Task<IActionResult> OnPostAsync(string email, string password)
    {
        var result = await _signInManager.PasswordSignInAsync(email, password, false, true);
        if (result.Succeeded)
        {
            await _basketRepository.UpdateAsync(new Basket { BuyerId = email });
        }
        return Page();
    }
}
