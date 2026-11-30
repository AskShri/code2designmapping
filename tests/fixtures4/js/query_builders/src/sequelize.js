const express = require('express');
const { Sequelize, DataTypes, Model } = require('sequelize');
const sequelize = new Sequelize(process.env.DATABASE_URL);
const Product = sequelize.define('product', { name: DataTypes.STRING }, { tableName: 'products' });
class Category extends Model {}
Category.init({ title: DataTypes.STRING }, { sequelize, tableName: 'categories' });
const app = express();
app.get('/s/products', async (req, res) => res.json(await Product.findAll()));
app.get('/s/categories', async (req, res) => res.json(await Category.findAll()));
app.listen(3002);
