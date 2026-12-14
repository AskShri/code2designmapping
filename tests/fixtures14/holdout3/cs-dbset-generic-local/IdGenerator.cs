using Microsoft.EntityFrameworkCore;
namespace Fix.Data;

// a generic helper: DbSet<TEntity> here is a local variable of a type parameter, not a table
internal class IdGenerator<TContext, TEntity> where TContext : DbContext where TEntity : class
{
  public int Next(TContext ctx, System.Reflection.PropertyInfo getter)
  {
    DbSet<TEntity> entities = (DbSet<TEntity>)getter.GetValue(ctx)!;
    return entities.Local.Count + 1;
  }
}
