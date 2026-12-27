<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  String cat = request.getParameter("cat");
  if (cat == null || !CATS.containsKey(cat)) cat = "digital";
  String sort = request.getParameter("sort");
  if (sort == null || sort.isEmpty()) sort = "id";

  List<String> items = new ArrayList<>();
  String error = null;
  // [의도된 약점 SI] ORDER BY 는 ? 로 바인딩할 수 없어서 문자열로 붙임 (흔한 실수). 카테고리는 바인딩함.
  String sql = "SELECT id, category, name, price, orig_price FROM products WHERE category = ? ORDER BY " + sort
             + ("price".equals(sort) ? " ASC" : " DESC");
  try (Connection c = db(); PreparedStatement ps = c.prepareStatement(sql)) {
    ps.setString(1, cat);
    try (ResultSet rs = ps.executeQuery()) {
      while (rs.next()) items.add(card(rs.getInt(1), rs.getString(2), rs.getString(3), rs.getInt(4), rs.getInt(5)));
    }
  } catch (SQLException e) {
    // [의도된 약점 IL] 개발 중 디버깅용으로 넣은 DB 오류 메시지 출력이 그대로 남음
    error = "상품을 불러오지 못했습니다. (" + e.getMessage() + ")";
  }
%>
<%@ include file="/WEB-INF/inc/header.jspf" %>
<div class="listhead">
  <h1><%= CATS.get(cat) %><small><%= items.size() %>개 상품</small></h1>
  <nav class="sort">
    <a href="/list.jsp?cat=<%= cat %>&sort=id"<%= "id".equals(sort) ? " class=\"on\"" : "" %>>최신순</a>
    <a href="/list.jsp?cat=<%= cat %>&sort=price"<%= "price".equals(sort) ? " class=\"on\"" : "" %>>낮은 가격순</a>
    <a href="/list.jsp?cat=<%= cat %>&sort=name"<%= "name".equals(sort) ? " class=\"on\"" : "" %>>이름순</a>
  </nav>
</div>
<% if (error != null) { %><p class="err"><%= esc(error) %></p><% } %>
<div class="grid"><% for (String h : items) out.print(h); %></div>
<%@ include file="/WEB-INF/inc/footer.jspf" %>
