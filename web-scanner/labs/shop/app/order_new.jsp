<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  if (loginNo == null) { response.sendRedirect("/login.jsp"); return; }
  if (!"POST".equals(request.getMethod())) { response.sendError(405); return; }
  int productId, qty;
  try {
    productId = Integer.parseInt(request.getParameter("productId"));
    qty = Integer.parseInt(request.getParameter("qty"));
  } catch (Exception e) { response.sendError(400); return; }
  if (qty < 1 || qty > 10) { response.sendError(400); return; }   // 수량 범위는 서버에서도 확인
  String receiver = request.getParameter("receiver");
  String address = request.getParameter("address");
  String phone = request.getParameter("phone");
  if (receiver == null || receiver.isEmpty()) receiver = loginName;
  if (address == null) address = "";
  if (phone == null) phone = "";

  int no = 0;
  try (Connection c = db()) {
    int price;
    // 가격은 화면에서 받지 않고 DB 에서 다시 읽음
    try (PreparedStatement ps = c.prepareStatement("SELECT price FROM products WHERE id = ?")) {
      ps.setInt(1, productId);
      try (ResultSet rs = ps.executeQuery()) {
        if (!rs.next()) { response.sendError(404); return; }
        price = rs.getInt(1);
      }
    }
    try (PreparedStatement ps = c.prepareStatement(
        "INSERT INTO orders (member_id, product_id, qty, total, receiver, address, phone) VALUES (?, ?, ?, ?, ?, ?, ?)",
        Statement.RETURN_GENERATED_KEYS)) {
      ps.setInt(1, loginNo); ps.setInt(2, productId); ps.setInt(3, qty); ps.setInt(4, price * qty);
      ps.setString(5, receiver); ps.setString(6, address); ps.setString(7, phone);
      ps.executeUpdate();
      try (ResultSet rs = ps.getGeneratedKeys()) { if (rs.next()) no = rs.getInt(1); }
    }
  }
  response.sendRedirect("/order.jsp?no=" + no);
%>
