// must not fire: no password, and a password that is filled in later
class Store
{
    const string Reports = "Server=db.example.com;Database=orders;Integrated Security=true";
    const string Template = "Server=db.example.com;Database=orders;User Id=app;Password={0}";
}
