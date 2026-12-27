<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  List<Object[]> rows = new ArrayList<>();   // {id, category, name, price, qty}
  int total = 0;
  if (cart != null && !cart.isEmpty()) {
    try (Connection c = db(); PreparedStatement ps = c.prepareStatement("SELECT id, category, name, price FROM products WHERE id = ?")) {
      for (Map.Entry<Integer, Integer> e : cart.entrySet()) {
        ps.setInt(1, e.getKey());
        try (ResultSet rs = ps.executeQuery()) {
          if (rs.next()) {
            rows.add(new Object[]{rs.getInt(1), rs.getString(2), rs.getString(3), rs.getInt(4), e.getValue()});
            total += rs.getInt(4) * e.getValue();
          }
        }
      }
    }
  }
  int ship = total == 0 || total >= 30000 ? 0 : 3000;
%>
<%@ include file="/WEB-INF/inc/header.jspf" %>
<h1 class="pagehead">장바구니</h1>
<% if (rows.isEmpty()) { %>
<p class="empty">장바구니가 비어 있습니다.<br><br><a class="btn pri sm" href="/index.jsp">쇼핑 계속하기</a></p>
<% } else { %>
<div class="cartlay">
  <div class="panel">
<% for (Object[] r : rows) { %>
    <div class="citem">
      <%= thumb((Integer) r[0], (String) r[1], false) %>
      <div><a href="/product.jsp?id=<%= r[0] %>"><%= esc((String) r[2]) %></a><br>
        <b><%= won((Integer) r[3] * (Integer) r[4]) %></b> <span style="color:#9a9fa8">· <%= r[4] %>개</span></div>
      <button type="button" class="rm" data-id="<%= r[0] %>">삭제</button>
    </div>
<% } %>
  </div>
  <aside class="panel sum">
    <dl>
      <dt>상품 금액</dt><dd><%= won(total) %></dd>
      <dt>배송비</dt><dd><%= ship == 0 ? "무료" : won(ship) %></dd>
      <dt><b>결제 예정 금액</b></dt><dd class="total"><%= won(total + ship) %></dd>
    </dl>
<% if (loginNo == null) { %>
    <a class="btn pri" style="width:100%" href="/login.jsp?returnUrl=/cart.jsp">로그인하고 주문하기</a>
<% } else { %>
    <form action="/order_cart.jsp" method="post" style="display:grid;gap:8px">
      <input name="receiver" placeholder="받는 분" value="<%= esc(loginName) %>">
      <input name="address" placeholder="주소">
      <input name="phone" placeholder="연락처">
      <button class="btn pri">주문하기</button>
    </form>
<% } %>
  </aside>
</div>
<% } %>
<script>
$(".rm").on("click", function () {
  $.post("/api/cart.jsp", { action: "remove", productId: $(this).data("id") }, function () { location.reload(); }, "json");
});
</script>
<%@ include file="/WEB-INF/inc/footer.jspf" %>
