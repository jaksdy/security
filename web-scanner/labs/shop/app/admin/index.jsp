<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  // [의도된 약점 AC-권한] 로그인만 확인하고 role 이 ADMIN 인지는 확인하지 않음
  //   (메뉴는 관리자에게만 보이게 숨겼으니 괜찮다고 생각한 경우)
  if (loginNo == null) { response.sendRedirect("/login.jsp?returnUrl=/admin/index.jsp"); return; }
%>
<%@ include file="/WEB-INF/inc/header.jspf" %>
<h1 class="pagehead">관리자 · 회원 관리</h1>
<div class="tablebox"><table>
  <tr><th>번호</th><th>아이디</th><th>이름</th><th>이메일</th><th>연락처</th><th>권한</th></tr>
<%
  try (Connection c = db();
       PreparedStatement ps = c.prepareStatement("SELECT id, username, name, email, phone, role FROM members ORDER BY id");
       ResultSet rs = ps.executeQuery()) {
    while (rs.next()) {
%>
  <tr>
    <td><%= rs.getInt(1) %></td><td><%= esc(rs.getString(2)) %></td><td><%= esc(rs.getString(3)) %></td>
    <td><%= esc(rs.getString(4)) %></td><td><%= esc(rs.getString(5)) %></td><td><span class="badge"><%= esc(rs.getString(6)) %></span></td>
  </tr>
<%
    }
  }
%>
</table></div>
<%@ include file="/WEB-INF/inc/footer.jspf" %>
