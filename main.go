package main

import (
	"net/http"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v4"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

// ==================== 统一响应 ====================

type Response struct {
	Code int         `json:"code"`
	Msg  string      `json:"msg"`
	Data interface{} `json:"data,omitempty"`
}

// ==================== 数据库模型 ====================

type User struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Username  string    `json:"username" gorm:"type:varchar(50);unique;not null"`
	Password  string    `json:"-" gorm:"type:varchar(100);not null"`
	CreatedAt time.Time `json:"createdAt" gorm:"autoCreateTime"`
}

type Article struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Title     string    `json:"title" gorm:"type:varchar(200);not null"`
	Content   string    `json:"content" gorm:"type:text;not null"`
	CreatedAt time.Time `json:"createdAt" gorm:"autoCreateTime"`
	UpdatedAt time.Time `json:"updatedAt" gorm:"autoUpdateTime"`
}

// ==================== 全局变量 ====================

var jwtSecret = []byte("blog_test_secret_2026")
var DB *gorm.DB

// ==================== 主函数 ====================

func main() {
	// 1. 连接数据库（修改为你的密码）
	dsn := "root:root@tcp(127.0.0.1:3306)/blog?charset=utf8mb4&parseTime=True&loc=Local"
	var err error
	DB, err = gorm.Open(mysql.Open(dsn), &gorm.Config{})
	if err != nil {
		panic("数据库连接失败: " + err.Error())
	}

	// 2. 自动建表（保留已有数据）
	DB.AutoMigrate(&User{}, &Article{})

	// 3. 若无管理员则创建默认管理员（密码123456）
	var count int64
	DB.Model(&User{}).Count(&count)
	if count == 0 {
		hashedPassword, _ := bcrypt.GenerateFromPassword([]byte("123456"), bcrypt.DefaultCost)
		DB.Create(&User{Username: "admin", Password: string(hashedPassword)})
		println("已创建默认管理员: admin / 123456")
	}

	// 4. 初始化Gin
	r := gin.Default()

	// 5. 跨域配置（AllowCredentials = false 才能用 *）
	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"*"},
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"*"},
		ExposeHeaders:    []string{"Content-Length"},
		AllowCredentials: false,
		MaxAge:           12 * time.Hour,
	}))

	// 6. 注册路由
	// 前台接口
	r.GET("/api/articles", getArticles)
	r.GET("/api/article/:id", getArticleDetail)

	// 登录接口
	r.POST("/api/login", login)

	// 后台接口
	admin := r.Group("/api/admin")
	admin.Use(JWTAuth())
	{
		admin.GET("/articles", getAdminArticles)
		admin.POST("/article", createArticle)
		admin.PUT("/article/:id", updateArticle)
		admin.DELETE("/article/:id", deleteArticle)
	}

	// 7. 启动服务
	println("服务启动成功: http://localhost:8080")
	r.Run(":8080")
}

// ==================== JWT中间件 ====================

func JWTAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := c.GetHeader("Authorization")
		if token == "" {
			c.JSON(http.StatusOK, Response{Code: 401, Msg: "请先登录"})
			c.Abort()
			return
		}

		claims := jwt.MapClaims{}
		_, err := jwt.ParseWithClaims(token, claims, func(token *jwt.Token) (interface{}, error) {
			return jwtSecret, nil
		})

		if err != nil {
			c.JSON(http.StatusOK, Response{Code: 401, Msg: "登录已过期"})
			c.Abort()
			return
		}

		c.Next()
	}
}

// ==================== 登录 ====================

func login(c *gin.Context) {
	var req struct {
		Username string `json:"username" binding:"required"`
		Password string `json:"password" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusOK, Response{Code: 400, Msg: "参数错误"})
		return
	}

	var user User
	if err := DB.Where("username = ?", req.Username).First(&user).Error; err != nil {
		c.JSON(http.StatusOK, Response{Code: 401, Msg: "账号不存在"})
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(req.Password)); err != nil {
		c.JSON(http.StatusOK, Response{Code: 401, Msg: "密码错误"})
		return
	}

	// 生成token
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user_id": user.ID,
		"exp":     time.Now().Add(24 * time.Hour).Unix(),
	})

	tokenString, err := token.SignedString(jwtSecret)
	if err != nil {
		c.JSON(http.StatusOK, Response{Code: 500, Msg: "生成token失败"})
		return
	}

	c.JSON(http.StatusOK, Response{Code: 200, Msg: "登录成功", Data: tokenString})
}

// ==================== 前台接口 ====================

// getArticles 获取所有文章
func getArticles(c *gin.Context) {
	var articles []Article
	if err := DB.Order("created_at desc").Find(&articles).Error; err != nil {
		c.JSON(http.StatusOK, Response{Code: 500, Msg: "查询失败"})
		return
	}
	c.JSON(http.StatusOK, Response{Code: 200, Msg: "成功", Data: articles})
}

// getArticleDetail 获取文章详情
func getArticleDetail(c *gin.Context) {
	id := c.Param("id")
	var article Article
	if err := DB.First(&article, id).Error; err != nil {
		c.JSON(http.StatusOK, Response{Code: 404, Msg: "文章不存在"})
		return
	}
	c.JSON(http.StatusOK, Response{Code: 200, Msg: "成功", Data: article})
}

// ==================== 后台接口 ====================

// getAdminArticles 后台文章列表
func getAdminArticles(c *gin.Context) {
	var articles []Article
	if err := DB.Order("created_at desc").Find(&articles).Error; err != nil {
		c.JSON(http.StatusOK, Response{Code: 500, Msg: "查询失败"})
		return
	}
	c.JSON(http.StatusOK, Response{Code: 200, Msg: "成功", Data: articles})
}

// createArticle 创建文章
func createArticle(c *gin.Context) {
	var article Article
	if err := c.ShouldBindJSON(&article); err != nil {
		c.JSON(http.StatusOK, Response{Code: 400, Msg: "参数错误: " + err.Error()})
		return
	}

	if article.Title == "" || article.Content == "" {
		c.JSON(http.StatusOK, Response{Code: 400, Msg: "标题和内容不能为空"})
		return
	}

	if err := DB.Create(&article).Error; err != nil {
		c.JSON(http.StatusOK, Response{Code: 500, Msg: "发布失败: " + err.Error()})
		return
	}

	c.JSON(http.StatusOK, Response{Code: 200, Msg: "发布成功"})
}

// updateArticle 更新文章
func updateArticle(c *gin.Context) {
	id := c.Param("id")
	var article Article
	if err := c.ShouldBindJSON(&article); err != nil {
		c.JSON(http.StatusOK, Response{Code: 400, Msg: "参数错误"})
		return
	}

	if article.Title == "" || article.Content == "" {
		c.JSON(http.StatusOK, Response{Code: 400, Msg: "标题和内容不能为空"})
		return
	}

	// 只更新 title 和 content 字段
	updates := map[string]interface{}{
		"title":   article.Title,
		"content": article.Content,
	}

	if err := DB.Model(&Article{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		c.JSON(http.StatusOK, Response{Code: 500, Msg: "更新失败"})
		return
	}

	c.JSON(http.StatusOK, Response{Code: 200, Msg: "更新成功"})
}

// deleteArticle 删除文章
func deleteArticle(c *gin.Context) {
	id := c.Param("id")
	if err := DB.Delete(&Article{}, id).Error; err != nil {
		c.JSON(http.StatusOK, Response{Code: 500, Msg: "删除失败"})
		return
	}
	c.JSON(http.StatusOK, Response{Code: 200, Msg: "删除成功"})
}
