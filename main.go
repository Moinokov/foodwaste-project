package main

import (
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
	"gorm.io/gorm"

	"fmt"
	"os"

	"gorm.io/driver/postgres"
	"gorm.io/gorm/logger"
)

type User struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	Email        string    `gorm:"unique;not null" json:"email"`
	PasswordHash string    `gorm:"not null" json:"-"`
	Role         string    `gorm:"not null" json:"role"` // "restaurant", "individual", "ngo"
	Name         string    `json:"name"`
	Phone        string    `json:"phone"`
	Address      string    `json:"address"`
	Lat          float64   `json:"lat"`
	Lng          float64   `json:"lng"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

type FoodItem struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	Title         string    `gorm:"not null" json:"title"`
	Category      string    `json:"category"`
	Quantity      string    `json:"quantity"`
	QuantityKg    *float64  `json:"quantityKg,omitempty"` // числовое значение для метрик
	ExpiryDays    int       `json:"expiryDays"`
	Status        string    `gorm:"default:available" json:"status"`
	Lat           float64   `gorm:"not null" json:"lat"`
	Lng           float64   `gorm:"not null" json:"lng"`
	IsFree        bool      `gorm:"default:true" json:"isFree"`
	Price         *float64  `json:"price,omitempty"`
	PickupAddress string    `json:"pickupAddress"`
	DonorID       uint      `gorm:"not null" json:"donorId"`
	DonorName     string    `json:"donorName"` // денормализовано для быстрых ответов
	CreatedAt     time.Time `json:"createdAt"`
	UpdatedAt     time.Time `json:"updatedAt"`
	User          User      `gorm:"foreignKey:DonorID" json:"-"`
}

type Claim struct {
	ID          uint       `gorm:"primaryKey" json:"id"`
	FoodItemID  uint       `gorm:"not null" json:"foodItemId"`
	ClaimerID   uint       `gorm:"not null" json:"claimerId"`
	Status      string     `gorm:"default:pending" json:"status"` // pending, approved, completed, cancelled
	RequestedAt time.Time  `json:"requestedAt"`
	PickupTime  *time.Time `json:"pickupTime,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	UpdatedAt   time.Time  `json:"updatedAt"`
}

type NGOPartnership struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	NGOID        uint      `json:"ngoId"`
	RestaurantID uint      `json:"restaurantId"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"createdAt"`
}

type DashboardStats struct {
	WasteReducedKg        int     `json:"wasteReducedKg"`
	CostSavings           int     `json:"costSavings"`
	NgoPartnerships       int     `json:"ngoPartnerships"`
	CarbonFootprintTons   float64 `json:"carbonFootprintTons"`
	ActiveRedistributions int     `json:"activeRedistributions"`
}

var jwtSecret = []byte("your-secret-key-change-in-production")

type Claims struct {
	UserID uint   `json:"user_id"`
	Role   string `json:"role"`
	jwt.RegisteredClaims
}

func generateJWT(userID uint, role string) (string, error) {
	claims := Claims{
		UserID: userID,
		Role:   role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(jwtSecret)
}

func authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Authorization header required"})
			return
		}
		tokenString := ""
		if len(authHeader) > 7 && authHeader[:7] == "Bearer " {
			tokenString = authHeader[7:]
		} else {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Invalid authorization format"})
			return
		}
		claims := &Claims{}
		token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
			return jwtSecret, nil
		})
		if err != nil || !token.Valid {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired token"})
			return
		}
		c.Set("userID", claims.UserID)
		c.Set("role", claims.Role)
		c.Next()
	}
}

func hashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(bytes), err
}

func checkPasswordHash(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

var DB *gorm.DB

func ConnectDatabase() {
	dsn := fmt.Sprintf("host=%s user=%s password=%s dbname=%s port=%s sslmode=disable TimeZone=Asia/Almaty",
		os.Getenv("DB_HOST"),
		os.Getenv("DB_USER"),
		os.Getenv("DB_PASSWORD"),
		os.Getenv("DB_NAME"),
		os.Getenv("DB_PORT"),
	)

	var err error
	DB, err = gorm.Open(postgres.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Info),
	})
	if err != nil {
		log.Fatal("Failed to connect to database: ", err)
	}

	log.Println("Database connected successfully")

	err = DB.AutoMigrate(&User{}, &FoodItem{}, &Claim{}, &NGOPartnership{})
	if err != nil {
		log.Fatal("Migration failed: ", err)
	}
	log.Println("Database migration completed")
}

func main() {
	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found, using defaults")
	}

	ConnectDatabase()

	seedDatabase()

	r := gin.Default()
	r.Use(cors.Default())

	r.POST("/api/auth/register", func(c *gin.Context) {
		var input struct {
			Email    string  `json:"email" binding:"required"`
			Password string  `json:"password" binding:"required"`
			Role     string  `json:"role" binding:"required,oneof=restaurant individual ngo"`
			Name     string  `json:"name"`
			Phone    string  `json:"phone"`
			Address  string  `json:"address"`
			Lat      float64 `json:"lat"`
			Lng      float64 `json:"lng"`
		}
		if err := c.ShouldBindJSON(&input); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		var existingUser User
		if err := DB.Where("email = ?", input.Email).First(&existingUser).Error; err == nil {
			c.JSON(http.StatusConflict, gin.H{"error": "User already exists"})
			return
		}
		hashedPwd, err := hashPassword(input.Password)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to hash password"})
			return
		}
		user := User{
			Email:        input.Email,
			PasswordHash: hashedPwd,
			Role:         input.Role,
			Name:         input.Name,
			Phone:        input.Phone,
			Address:      input.Address,
			Lat:          input.Lat,
			Lng:          input.Lng,
			CreatedAt:    time.Now(),
			UpdatedAt:    time.Now(),
		}
		if err := DB.Create(&user).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create user"})
			return
		}
		token, err := generateJWT(user.ID, user.Role)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate token"})
			return
		}
		c.JSON(http.StatusCreated, gin.H{
			"token": token,
			"user": gin.H{
				"id":    user.ID,
				"email": user.Email,
				"role":  user.Role,
				"name":  user.Name,
			},
		})
	})

	r.POST("/api/auth/login", func(c *gin.Context) {
		var input struct {
			Email    string `json:"email" binding:"required"`
			Password string `json:"password" binding:"required"`
		}
		if err := c.ShouldBindJSON(&input); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		var user User
		if err := DB.Where("email = ?", input.Email).First(&user).Error; err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
			return
		}
		if !checkPasswordHash(input.Password, user.PasswordHash) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
			return
		}
		token, err := generateJWT(user.ID, user.Role)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate token"})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"token": token,
			"user": gin.H{
				"id":    user.ID,
				"email": user.Email,
				"role":  user.Role,
				"name":  user.Name,
			},
		})
	})

	r.GET("/api/food-items", func(c *gin.Context) {
		status := c.DefaultQuery("status", "available")
		var items []FoodItem
		query := DB.Where("status = ?", status)
		query.Find(&items)
		c.JSON(http.StatusOK, gin.H{"items": items})
	})

	r.GET("/api/food-items/:id", func(c *gin.Context) {
		id, err := strconv.Atoi(c.Param("id"))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
			return
		}
		var item FoodItem
		result := DB.First(&item, id)
		if result.Error == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "Food item not found"})
			return
		}
		c.JSON(http.StatusOK, item)
	})

	r.POST("/api/food-items", authMiddleware(), func(c *gin.Context) {
		userID := c.GetUint("userID")
		role := c.GetString("role")
		var newItem FoodItem
		if err := c.ShouldBindJSON(&newItem); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if role != "restaurant" && role != "individual" {
			c.JSON(http.StatusForbidden, gin.H{"error": "Only restaurants or individuals can donate food"})
			return
		}
		newItem.DonorID = userID
		var user User
		DB.First(&user, userID)
		newItem.DonorName = user.Name
		newItem.CreatedAt = time.Now()
		newItem.UpdatedAt = time.Now()
		if newItem.Status == "" {
			newItem.Status = "available"
		}
		if err := DB.Create(&newItem).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create"})
			return
		}
		c.JSON(http.StatusCreated, newItem)
	})

	r.PUT("/api/food-items/:id", authMiddleware(), func(c *gin.Context) {
		userID := c.GetUint("userID")
		role := c.GetString("role")
		id, err := strconv.Atoi(c.Param("id"))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
			return
		}
		var item FoodItem
		if err := DB.First(&item, id).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Food item not found"})
			return
		}
		if item.DonorID != userID && role != "admin" {
			c.JSON(http.StatusForbidden, gin.H{"error": "Permission denied"})
			return
		}
		var updates struct {
			Status string `json:"status"`
		}
		if err := c.ShouldBindJSON(&updates); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if err := DB.Model(&item).Update("status", updates.Status).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"message": "updated"})
	})

	r.DELETE("/api/food-items/:id", authMiddleware(), func(c *gin.Context) {
		userID := c.GetUint("userID")
		role := c.GetString("role")
		id, err := strconv.Atoi(c.Param("id"))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
			return
		}
		var item FoodItem
		if err := DB.First(&item, id).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Food item not found"})
			return
		}
		if item.DonorID != userID && role != "admin" {
			c.JSON(http.StatusForbidden, gin.H{"error": "Permission denied"})
			return
		}
		if err := DB.Delete(&item).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"message": "deleted"})
	})

	r.GET("/api/food-items/nearby", func(c *gin.Context) {
		lat, _ := strconv.ParseFloat(c.Query("lat"), 64)
		lng, _ := strconv.ParseFloat(c.Query("lng"), 64)
		radius := 10.0

		var items []struct {
			FoodItem
			Distance float64 `gorm:"column:distance"`
		}
		sql := `
			SELECT *, ST_DistanceSphere(ST_MakePoint(?, ?), ST_MakePoint(lng, lat)) as distance
			FROM food_items
			WHERE status = 'available'
			AND ST_DistanceSphere(ST_MakePoint(?, ?), ST_MakePoint(lng, lat)) <= ?
			ORDER BY distance
		`
		DB.Raw(sql, lng, lat, lng, lat, radius*1000).Scan(&items)
		c.JSON(http.StatusOK, gin.H{"items": items})
	})

	r.GET("/api/dashboard/stats", func(c *gin.Context) {
		var wasteReduced float64
		DB.Model(&Claim{}).Where("status = ?", "completed").Select("SUM(food_items.quantity_kg)").Joins("JOIN food_items ON claims.food_item_id = food_items.id").Scan(&wasteReduced)

		var activeRedistributions int64
		DB.Model(&Claim{}).Where("status = ?", "approved").Count(&activeRedistributions)

		var ngoPartnerships int64
		DB.Model(&User{}).Where("role = ?", "ngo").Count(&ngoPartnerships)

		costSavings := int(wasteReduced * 150)
		carbonFootprint := wasteReduced * 0.5

		stats := DashboardStats{
			WasteReducedKg:        int(wasteReduced),
			CostSavings:           costSavings,
			NgoPartnerships:       int(ngoPartnerships),
			CarbonFootprintTons:   carbonFootprint,
			ActiveRedistributions: int(activeRedistributions),
		}
		c.JSON(http.StatusOK, stats)
	})

	r.Run(":8080")
}

func seedDatabase() {
	var count int64
	DB.Model(&FoodItem{}).Count(&count)
	if count > 0 {
		log.Println("Database already seeded")
		return
	}

	log.Println("Seeding database...")

	hashed, _ := hashPassword("test123")
	donor := User{
		Email:        "donor@example.com",
		PasswordHash: hashed,
		Role:         "restaurant",
		Name:         "Food Bank Central",
		Phone:        "+123456789",
		Address:      "Noida Sec 63",
		Lat:          28.6139,
		Lng:          77.2090,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}
	DB.Create(&donor)

	items := []FoodItem{
		{
			Title:         "Fresh Vegetables",
			Category:      "Vegetables",
			Quantity:      "45kg",
			QuantityKg:    ptr(45.0),
			ExpiryDays:    2,
			Status:        "available",
			Lat:           28.6139,
			Lng:           77.2090,
			IsFree:        true,
			PickupAddress: "Noida Sec 63",
			DonorID:       donor.ID,
			DonorName:     donor.Name,
			CreatedAt:     time.Now(),
			UpdatedAt:     time.Now(),
		},
		{
			Title:         "Bread & Pastries",
			Category:      "Bread",
			Quantity:      "23 units",
			QuantityKg:    ptr(10.0),
			ExpiryDays:    1,
			Status:        "available",
			Lat:           28.6129,
			Lng:           77.2290,
			IsFree:        true,
			PickupAddress: "Mayur Vihar Phase 3",
			DonorID:       donor.ID,
			DonorName:     donor.Name,
			CreatedAt:     time.Now(),
			UpdatedAt:     time.Now(),
		},
		{
			Title:         "Dairy Products",
			Category:      "Dairy",
			Quantity:      "18kg",
			QuantityKg:    ptr(18.0),
			ExpiryDays:    3,
			Status:        "available",
			Lat:           28.6539,
			Lng:           77.1690,
			IsFree:        true,
			PickupAddress: "Homeless Shelter West Side",
			DonorID:       donor.ID,
			DonorName:     donor.Name,
			CreatedAt:     time.Now(),
			UpdatedAt:     time.Now(),
		},
	}
	for _, item := range items {
		DB.Create(&item)
	}
	log.Println("Seeding completed")
}

func ptr[T any](v T) *T {
	return &v
}
