<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  if (loginNo == null) { response.sendRedirect("/login.jsp"); return; }
  if (!"POST".equals(request.getMethod())) { response.sendError(405); return; }
  int productId, rating;
  try {
    productId = Integer.parseInt(request.getParameter("productId"));
    rating = Math.max(1, Math.min(5, Integer.parseInt(request.getParameter("rating"))));
  } catch (Exception e) { response.sendError(400); return; }
  String content = request.getParameter("content");
  if (content == null || content.trim().isEmpty()) { response.sendRedirect("/product.jsp?id=" + productId); return; }
  // [의도된 약점 CF] CSRF 토큰 없음 (로그인 쿠키만 있으면 다른 사이트에서도 등록 가능)
  try (Connection c = db();
       PreparedStatement ps = c.prepareStatement(
           "INSERT INTO reviews (product_id, member_id, rating, content) VALUES (?, ?, ?, ?)")) {
    ps.setInt(1, productId);
    ps.setInt(2, loginNo);
    ps.setInt(3, rating);
    ps.setString(4, content);
    ps.executeUpdate();
  }
  response.sendRedirect("/product.jsp?id=" + productId);
%>
