<%@ page contentType="application/json; charset=UTF-8" import="java.sql.*, java.util.*" %><%@ include file="/WEB-INF/inc/api.jspf" %><%
  // 장바구니 API — 세션에 {상품번호: 수량} 으로 보관. POST action=add|remove|list
  // (로그인 없이도 담을 수 있음. 주문할 때 로그인 확인)
  @SuppressWarnings("unchecked")
  Map<Integer, Integer> cart = (Map<Integer, Integer>) session.getAttribute("cart");
  if (cart == null) { cart = new LinkedHashMap<>(); session.setAttribute("cart", cart); }

  if (!"POST".equals(request.getMethod())) {
    response.setStatus(405);
    out.print("{\"ok\":false,\"message\":\"POST 만 지원합니다.\"}");
    return;
  }
  String action = request.getParameter("action");
  int productId, qty;
  try {
    productId = Integer.parseInt(request.getParameter("productId"));
    String q = request.getParameter("qty");
    qty = q == null ? 1 : Integer.parseInt(q);
  } catch (Exception e) {
    response.setStatus(400);
    out.print("{\"ok\":false,\"message\":\"잘못된 요청입니다.\"}");
    return;
  }
  if ("add".equals(action)) {
    if (qty < 1 || qty > 10) { response.setStatus(400); out.print("{\"ok\":false,\"message\":\"수량은 1~10개입니다.\"}"); return; }
    try (Connection c = db(); PreparedStatement ps = c.prepareStatement("SELECT 1 FROM products WHERE id = ?")) {
      ps.setInt(1, productId);
      try (ResultSet rs = ps.executeQuery()) {
        if (!rs.next()) { response.setStatus(404); out.print("{\"ok\":false,\"message\":\"없는 상품입니다.\"}"); return; }
      }
    }
    cart.merge(productId, qty, (a, b) -> Math.min(10, a + b));
  } else if ("remove".equals(action)) {
    cart.remove(productId);
  }
  int count = 0;
  for (int n : cart.values()) count += n;
  out.print("{\"ok\":true,\"count\":" + count + "}");
%>
