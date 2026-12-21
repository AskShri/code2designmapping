namespace ContosoUniversity.Models;

public class Instructor
{
    public int Id { get; set; }
    public string LastName { get; set; }
    public OfficeAssignment OfficeAssignment { get; set; }
    public ICollection<CourseAssignment> CourseAssignments { get; set; }
}

public class OfficeAssignment
{
    public int InstructorId { get; set; }
    public string Location { get; set; }
}

public class CourseAssignment
{
    public int InstructorId { get; set; }
    public int CourseId { get; set; }
}
