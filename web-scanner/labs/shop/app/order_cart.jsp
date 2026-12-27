<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  if (loginNo == null) { response.sendRedirect("/login.jsp?returnUrl=/cart.jsp"); return; }
  if (!"POST".equals(request.getMethod())) { response.sendError(405); return; }
  if (cart == null || cart.isEmpty()) { response.sendRedirect("/cart.jsp"); return; }
  String receiver = request.getParameter("receiver");
  String address = request.getParameter("address");
  String phone = request.getParameter("phone");
  if (receiver == null || receiver.isEmpty()) receiver = loginName;
  if (address == null) address = "";
  if (phone == null) phone = "";

  // [의도된 약점 CF] CSRF 토큰 없음
  try (Connection c = db();
       PreparedStatement price = c.prepareStatement("SELECT price FROM products WHERE id = ?");
       PreparedStatement ins = c.prepareStatement(
           "INSERT INTO orders (member_id, product_id, qty, total, receiver, address, phone) VALUES (?, ?, ?, ?, ?, ?, ?)")) {
    for (Map.Entry<Integer, Integer> e : cart.entrySet()) {
      price.setInt(1, e.getKey());
      try (ResultSet rs = price.executeQuery()) {
        if (!rs.next()) continue;
        ins.setInt(1, loginNo); ins.setInt(2, e.getKey()); ins.setInt(3, e.getValue());
        ins.setInt(4, rs.getInt(1) * e.getValue());   // 금액은 DB 가격 기준
        ins.setString(5, receiver); ins.setString(6, address); ins.setString(7, phone);
        ins.executeUpdate();
      }
    }
  }
  cart.clear();
  response.sendRedirect("/mypage.jsp");
%>
