# JW SHOP (연습용 JSP 쇼핑몰) — Tomcat 9 + MariaDB JDBC 드라이버
# 앱 파일(app/)은 compose 에서 읽기 전용으로 붙인다 → JSP 를 고치면 다시 빌드 없이 바로 반영됨
FROM tomcat:9.0-jdk17-temurin

# MariaDB JDBC 드라이버 (Maven Central 공식 저장소, 버전 고정)
ADD https://repo1.maven.org/maven2/org/mariadb/jdbc/mariadb-java-client/3.4.1/mariadb-java-client-3.4.1.jar /usr/local/tomcat/lib/

# 공지 첨부파일 (download.jsp 가 여기서 읽음)
COPY files/ /usr/local/shop/files/
