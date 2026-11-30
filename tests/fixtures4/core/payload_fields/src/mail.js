const nodemailer = require("nodemailer");
const transporter = nodemailer.createTransport({ host: process.env.SMTP_HOST, port: 465 });

exports.sendLoginLink = async (to, link) => {
  return transporter.sendMail({ to, subject: "Login", text: `${process.env.BASE_URL}/login/verify/${link}` });
};

exports.sendReceipt = async (to, orderId) => {
  return transporter.sendMail({ to, subject: "Your order", text: `Order ${orderId} received` });
};
