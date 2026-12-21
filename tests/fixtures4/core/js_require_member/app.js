const express = require("express");
const usersDirect = require("./controllers/users-controller");
const tagsDirect = require("./controllers/tags-controller");
const ctrl = require("./controllers").users;
const tctrl = require("./controllers").tags;
const app = express();
app.get("/a/users", usersDirect.list);   // object-literal method, direct require
app.get("/a/tags", tagsDirect.list);     // exports.list, direct require
app.get("/b/users", ctrl.list);          // object-literal method via index member
app.get("/b/tags", tctrl.list);          // exports.list via index member
app.listen(3000);
