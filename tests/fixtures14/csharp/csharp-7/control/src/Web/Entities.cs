namespace Web;
public class Author
{
    public int Id { get; set; }
    public string Name { get; set; }
    public List<Comment> Comments { get; set; }
}
public class Article
{
    public int Id { get; set; }
    public string Title { get; set; }
    public List<Comment> Comments { get; set; }
}
public class Comment
{
    public int Id { get; set; }
    public string Body { get; set; }
    public int ArticleId { get; set; }
    public Article Article { get; set; }
    public int? AuthorId { get; set; }
    public Author Author { get; set; }
}
