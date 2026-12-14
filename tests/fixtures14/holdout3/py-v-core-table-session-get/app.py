from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import Table, Column, Integer, ForeignKey, MetaData
from sqlalchemy.orm import relationship

app = Flask(__name__, static_folder=None)
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://localhost/example'
db = SQLAlchemy(app)

book_author = Table(
    "book_author", db.metadata,
    Column("book_id", Integer, ForeignKey("books.id")),
    Column("author_id", Integer, ForeignKey("authors.id")),
)


class Book(db.Model):
    __tablename__ = 'books'
    id = Column(Integer, primary_key=True)
    authors = relationship("Author", secondary=book_author, back_populates="books")


class Author(db.Model):
    __tablename__ = 'authors'
    id = Column(Integer, primary_key=True)
    books = relationship("Book", secondary="book_author", back_populates="authors")


@app.route('/books/<bid>/authors')
def book_authors(bid):
    book = db.session.get(Book, bid)
    return jsonify([a.id for a in book.authors])


@app.route('/books/<bid>', methods=['DELETE'])
def unlink(bid):
    db.session.execute(book_author.delete().where(book_author.c.book_id == bid))
    return ''
