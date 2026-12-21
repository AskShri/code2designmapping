const express=require('express');const app=express();app.get('/b',(q,s)=>s.json({}));app.listen(4000);
