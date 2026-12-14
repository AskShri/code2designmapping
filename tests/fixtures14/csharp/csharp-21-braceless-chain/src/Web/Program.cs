var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
if (app.Environment.IsDevelopment())
    app.UseDeveloperExceptionPage();
else if (app.Environment.IsStaging())
    app.UseExceptionHandler("/Error");
else
    app.UseSwagger();
if (useFeature) { app.UseDeveloperExceptionPage(); } else { app.UseSwaggerUI(); }
app.MapGet("/api/orders", () => Results.Ok());
app.Run();
