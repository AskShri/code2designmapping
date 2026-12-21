package core

// ReportError notifies an external service of an error. The main package replaces it at startup.
var ReportError = func(err error) {}
