<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  if (loginNo == null) { response.sendRedirect("/login.jsp?returnUrl=/mypage.jsp"); return; }
  int no;
  try { no = Integer.parseInt(request.getParameter("no")); } catch (Exception e) { response.sendError(404); return; }

  String[] o = null;
  // [의도된 약점 AC-IDOR] 로그인 여부만 보고, 이 주문이 '내 주문'인지(member_id) 확인하지 않음
  try (Connection c = db();
       PreparedStatement ps = c.prepareStatement(
           "SELECT o.no, p.name, o.qty, o.total, o.receiver, o.address, o.phone, DATE_FORMAT(o.created, '%Y.%m.%d %H:%i') "
           + "FROM orders o JOIN products p ON p.id = o.product_id WHERE o.no = ?")) {
    ps.setInt(1, no);
    try (ResultSet rs = ps.executeQuery()) {
      if (rs.next()) {
        o = new String[8];
        for (int i = 0; i < 8; i++) o[i] = rs.getString(i + 1);
      }
    }
  }
  if (o == null) { response.sendError(404); return; }
%>
<%@ include file="/WEB-INF/inc/header.jspf" %>
<h1 class="pagehead">주문 상세 <small style="color:#9a9fa8;font-size:15px">No. <%= o[0] %></small></h1>
<div class="tablebox"><table>
  <tr><th style="width:140px">상품</th><td><%= esc(o[1]) %> × <%= o[2] %></td></tr>
  <tr><th>결제 금액</th><td><b><%= won(Integer.parseInt(o[3])) %></b></td></tr>
  <tr><th>받는 분</th><td><%= esc(o[4]) %></td></tr>
  <tr><th>배송지</th><td><%= esc(o[5]) %></td></tr>
  <tr><th>연락처</th><td><%= esc(o[6]) %></td></tr>
  <tr><th>주문 일시</th><td><%= o[7] %></td></tr>
  <tr><th>상태</th><td><span class="badge">배송 준비</span></td></tr>
</table></div>
<p style="margin-top:16px"><a class="btn sec sm" href="/mypage.jsp">주문 목록</a></p>
<%@ include file="/WEB-INF/inc/footer.jspf" %>
