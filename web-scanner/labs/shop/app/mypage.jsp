<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  if (loginNo == null) { response.sendRedirect("/login.jsp?returnUrl=/mypage.jsp"); return; }
  List<String[]> orders = new ArrayList<>();
  try (Connection c = db();
       PreparedStatement ps = c.prepareStatement(
           "SELECT o.no, p.name, o.qty, o.total, DATE_FORMAT(o.created, '%Y.%m.%d') FROM orders o JOIN products p ON p.id = o.product_id "
           + "WHERE o.member_id = ? ORDER BY o.no DESC")) {
    ps.setInt(1, loginNo);
    try (ResultSet rs = ps.executeQuery()) {
      while (rs.next()) orders.add(new String[]{rs.getString(1), rs.getString(2), rs.getString(3), won(rs.getInt(4)), rs.getString(5)});
    }
  }
%>
<%@ include file="/WEB-INF/inc/header.jspf" %>
<div class="mylay">
  <aside class="myside">
    <p class="hello"><%= esc(loginName) %>님</p>
    <span class="grade">일반 회원</span>
    <nav><a href="/mypage.jsp"><b>주문 내역</b></a><a href="/cart.jsp">장바구니</a><a href="/notice.jsp">고객센터</a><a href="/logout.jsp">로그아웃</a></nav>
  </aside>
  <section>
    <h1 class="pagehead">주문 내역</h1>
<% if (orders.isEmpty()) { %>
    <p class="empty">주문 내역이 없습니다.</p>
<% } else { %>
    <div class="tablebox"><table>
      <tr><th>주문번호</th><th>상품</th><th>수량</th><th>결제 금액</th><th>주문일</th><th>상태</th></tr>
<% for (String[] o : orders) { %>
      <tr><td><a href="/order.jsp?no=<%= o[0] %>" style="color:var(--blue)"><%= o[0] %></a></td><td><%= esc(o[1]) %></td>
          <td><%= o[2] %></td><td><%= o[3] %></td><td><%= o[4] %></td><td><span class="badge">배송 준비</span></td></tr>
<% } %>
    </table></div>
<% } %>
  </section>
</div>
<%@ include file="/WEB-INF/inc/footer.jspf" %>
