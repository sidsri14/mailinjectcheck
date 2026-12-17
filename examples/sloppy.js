const message = {
  to: user.email,
  subject: `New message from ${req.body.name}`,
  headers: { "Reply-To": req.body.replyTo },
};
msg["Subject"] = f"Subject: {req.form['subject']}";
// mail($to, $subject, $body, "From: " . $_POST["email"]);
mail($to, $subject, $body, "From: " . $_POST["email"]);
// EXAMPLE ONLY - DO NOT USE
