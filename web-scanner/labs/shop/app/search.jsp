<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  String q = request.getParameter("q");
  if (q == null) q = "";
  List<String> items = new ArrayList<>();
  if (!q.isEmpty()) {
    // SQL 은 안전: LIKE 값도 바인딩
    try (Connection c = db();
         PreparedStatement ps = c.prepareStatement(
             "SELECT id, category, name, price, orig_price FROM products WHERE name LIKE ? OR descr LIKE ? ORDER BY id")) {
      ps.setString(1, "%" + q + "%");
      ps.setString(2, "%" + q + "%");
      try (ResultSet rs = ps.executeQuery()) {
        while (rs.next()) items.add(card(rs.getInt(1), rs.getString(2), rs.getString(3), rs.getInt(4), rs.getInt(5)));
      }
    }
  }
%>
<%@ include file="/WEB-INF/inc/header.jspf" %>
<div class="listhead">
  <%-- [의도된 약점 XS] 위쪽 검색창 value 는 esc() 했지만 여기 제목 줄에서는 빠뜨림 --%>
  <h1>'<%= q %>' 검색 결과<small><%= items.size() %>개 상품</small></h1>
  <form action="/search.jsp" method="get" class="inline" style="min-width:280px">
    <input name="q" value="<%= esc(q) %>" aria-label="결과 내 검색"><button class="btn pri sm">검색</button>
  </form>
</div>
<% if (items.isEmpty()) { %>
<p class="empty">검색 결과가 없습니다. 다른 검색어를 입력해 보세요.</p>
<% } else { %>
<div class="grid"><% for (String h : items) out.print(h); %></div>
<% } %>
<%@ include file="/WEB-INF/inc/footer.jspf" %>
