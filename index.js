require("dotenv").config();
const cors = require("cors");
const express = require("express");
const axios = require("axios");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const cloudinary = require("cloudinary").v2; // configured automatically from the CLOUDINARY_URL env var
const USE_CLOUDINARY = !!process.env.CLOUDINARY_URL;
const UPLOAD_DIR = process.env.UPLOAD_DIR || "uploads";
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
const app = express();
app.use(cors());

const PORT = process.env.PORT || 3000;
app.use(express.json());

const storage = multer.diskStorage({destination: function (req, file, cb) {cb(null, UPLOAD_DIR);},
  filename: function (req, file, cb) {
  const uniqueName = Date.now() + "-" + Math.round(Math.random() * 1E9) + path.extname(file.originalname);
  cb(null, uniqueName);
  }
})

const upload = multer({storage: storage})
app.use("/uploads", express.static(UPLOAD_DIR))
// MongoDB connection setup  
const uri = process.env.MONGODB_URI;
const { MongoClient, ObjectId} = require("mongodb");
const base64 = require("base-64");
let client;
let db;

// Function to connect to MongoDB
async function connectToDatabase() {
  // console.log(uri)
  client = new MongoClient(process.env.MONGODB_URI);
  await client.connect();
  db = client.db("PotholeDetection");
}

// fake database so i can test
function setDb(database) {
  db = database;
}

// Middleware for Basic Authentication
async function basicAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Basic ")) {
    return res.status(401)
    .json({ message: "Missing or invalid Authorization header" });
  }

  // Split the credentials into user/password
  const base64Credentials = authHeader.split(" ")[1];
  const credentials = base64.decode(base64Credentials).split(":");
  const email = credentials[0];
  const password = credentials[1];

  // Read MongoDB
  const collection = db.collection("users");
  const user = await collection.findOne({ email });

  // if user not found
  if (!user) {
    return res.status(401).json({ message: "User not found" });
  }

  // Decode and check the password
  const decodeStoredPassword = base64.decode(user.password);
  if (decodeStoredPassword !== password) {
    return res.status(401).json({ message: "Invalid password" });
  }
  req.user = user;
  next();
}

// Endpoint to handle user signup
app.post("/signup", async (req, res) => {
    try {
      const user = req.body;
      // validating the user input fields
      if (!user.name || !user.name.trim()) {throw new Error("Name is required");}
      if (!user.email || !user.email.includes("@")) {throw new Error("Invalid email format");}
      if (!user.password || user.password.length < 8) {
        throw new Error("Password must be at least 8 characters long")
      }
      if (user.password !== user.confirmPassword) {throw new Error("Passwords do not match");}
      const collection = db.collection("users");
      const existingUser = await collection.findOne({email: user.email})
      if (existingUser) {
        throw new Error("An account with this email already exists");
      }
      delete user.confirmPassword;
      user.role = "user";
      user.password = base64.encode(user.password);
      const result = await collection.insertOne({ ...user, createdAt: new Date()})
      const token = jwt.sign(
          {
            id: result.insertedId.toString(),
            email: user.email,
            role: user.role
          },
        process.env.JWT_SECRET,
        {expiresIn: "2h"}
      )
      res.status(201).json({
        id: result.insertedId.toString(),
        name: user.name,
        email: user.email,
        role: user.role,
        token: token
      })
  } catch (error) {
    console.error("Signup error:", error);
    res.status(400).json({message: error.message})
  }
})

// Jwt middleware
function authenticateToken(req, res, next) {
  const authHeader = req.headers.authorization;
    if (!authHeader) {
      return res.status(401).json({message: "No token provided"})
    }
    const token = authHeader.split(" ")[1];
    if (!token) {
      return res.status(401).json({message: "Invalid token"});
    }
    try {
        const decoded = jwt.verify(
          token,
          process.env.JWT_SECRET
        )
        req.user = decoded;
        next();
    } catch (error) {
      return res.status(403).json({message: "Invalid or expired token"})
    }
}

app.post("/login",basicAuth, async (req, res) => {
  const token = jwt.sign({
    id: req.user._id,
    email: req.user.email,
    role: req.user.role
  },
    process.env.JWT_SECRET,
    {
      expiresIn: "2h"
    }
)
    res.json({
        id: req.user._id,
        name: req.user.name,
        email: req.user.email,
        role: req.user.role,
        token: token
    });
});

app.use(authenticateToken)

// tHis is so that the superadmin can see all users but their password is removed for safety
app.get("/users", async (req, res) => {
    try {
        if (req.user.role !== "superAdmin") {
          return res.status(403).json({
          message: "Access Denied"
        });
      }
        const collection = db.collection("users");
        const users = await collection.find({role: {$in: ["municipality", "superAdmin"]}},
        {projection: {
          name: 1,
          email: 1,
          role: 1
        }}).toArray();
      res.json(users)
    } catch (error) {
      console.error("Error fetching users:", error);
      res.status(500).json({
      message: "Internal Server Error"
    });
  }
});

// so that the superadmin can promote users
app.put("/users/promote", async (req, res) => {
    try {
        //only the SuperAdmin can promote users
        if (req.user.role !== "superAdmin") {
          return res.status(403).json({
            message: "Access Denied"
          });
        }
        const { email, role } = req.body;
        // the email is required
        if (!email) { 
          return res.status(400).json({ message: "Email is required"})
        }
        // the promotion role is required
        if (!role) {
          return res.status(400).json({message: "Role is required"});
        }

        //the role options
        const allowedRoles = ["user","municipality"];
        if (!allowedRoles.includes(role)) {
            return res.status(400).json({
            message: "Invalid role"
    });
}
  const collection = db.collection("users");
    //searching for the user by their email
    const user = await collection.findOne({email: email});
    if (!user) {
        return res.status(404).json({
        message: "User not found"
      });
    }
      //changnig their role
      const result = await collection.updateOne({email: email},
            {$set: {
              role: role
            }
        }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({
      message: "User not found"
    });
  }
    res.json({message: "User promoted successfully",
      user: {  id: user._id, name: user.name, email: user.email, role: role}
  });
    } catch (error) {
        console.error("Error promoting user:", error);
        res.status(500).json({
        message: "Internal Server Error"
      });
    }
});

app.put("/users/demote", async (req, res) => {

    try {
        // only Super Admin can demote users so it checks for roles
        if (req.user.role !== "superAdmin") {
          return res.status(403).json({message: "Access Denied"});
        }
        const { email } = req.body;
        if (!email) {
          return res.status(400).json({message: "Email is required"});
        }
        const collection = db.collection("users");
        // finding a user with the email
        const user = await collection.findOne({email: email})

        if (!user) {
          return res.status(404).json({message: "User not found"});
        }
        // only superadmin and municipality users can be demoted
        if ( user.role !== "superAdmin" && user.role !== "municipality") {
          return res.status(400).json({message: "This user cannot be demoted"});
        }
        // put them back to being a normal user
        const result = await collection.updateOne(
          {email: email},
          {$set: {role: "user"}}
        );

        if (result.matchedCount === 0) {
          return res.status(404).json({message: "User not found"});
        }
        res.json({
          message: "User demoted successfully",
          user: { id: user._id, name: user.name, email: user.email, role: "user"}
        });
    } catch (error) {
      console.error("Error demoting user:",error);
      res.status(500).json({message: "Internal Server Error"});
    }

});

// Endpoint to post location
app.post("/locations", async (req, res) => {
    try {
        const { latitude, longitude } = req.body;
        const lat = Number(latitude);
        const lng = Number(longitude);
        if (latitude == null || longitude == null || latitude === "" || longitude === "" || Number.isNaN(lat) || Number.isNaN(lng)) {
          return res.status(400).json({ message: "Latitude and longitude are required and must be numbers" });
        }
        if (lat < -90 || lat > 90 || lng < -180 || lng > 180) {
          return res.status(400).json({ message: "Latitude or longitude is out of range" });
        }
        const collection = db.collection("locations");
        const result = await collection.insertOne({
          userId: req.user.id,
          latitude: lat,
          longitude: lng,
          createdAt: new Date(),
        });
        res.status(201).json({ message: "Location submitted successfully" });
    } catch (error) {
        console.error("Error submitting location: ", error);
        res.status(500).json({ message: "Internal Server Error" });
    }
});

//Endpoint to get locations
app.get("/locations", async (req, res) => {
    try {
        const {userId} = req.query;
        const collection = db.collection("locations");
        const locations = await collection.find({ userId: req.user.id }).toArray();
        res.json(locations);
    } catch (error) {
        console.error("Error fetching locations: ", error);
        res.status(500).json({ message: "Internal Server Error" });
    }
});

// Endpoint to post report
app.post("/report", upload.single("image"), async (req, res) => {
    try {
      const { location, latitude, longitude,severity, description} = req.body;
      if (!location) {
        return res.status(400).json({message: "Location is required"});
      }
      if (!severity) {
        return res.status(400).json({message: "Severity is required"});
      }
      if (!description) {
        return res.status(400).json({message: "Description is required"});
      }
      if (!req.file) {return res.status(400).json({message: "Pothole image is required"});
      }
      // With Cloudinary configured, store the photo there and keep its permanent URL.
      // Otherwise fall back to the local uploads folder (used by tests / local dev).
      let image = req.file.filename;
      if (USE_CLOUDINARY) {
        const uploaded = await cloudinary.uploader.upload(req.file.path, {folder: "pothole-reports"});
        image = uploaded.secure_url;
        fs.unlink(req.file.path, () => {});
      }
      const collection = db.collection("reports");
      const result = await collection.insertOne({ userId: req.user.id, location, latitude, longitude, severity, description, image,status: "Pending", createdAt: new Date()});
      res.status(201).json({message: "Thank you for your report",reportId: result.insertedId, image});
    } catch (error) {
      console.error( "Error submitting report:", error);
      res.status(500).json({message: "Internal Server Error"});
    }
})

  // gets reports by user id
app.get("/reports/user/:id", async (req, res) => {
  try {
    // people may only read their own reports (municipality / superAdmin may read anyone's)
    if (req.user.role === "user" && String(req.user.id) !== req.params.id) {
      return res.status(403).json({ message: "Not allowed" });
    }
    const collection = db.collection("reports");
    const reports = await collection.find({ userId: req.params.id }).sort({ createdAt: -1 }).toArray();
    res.json(reports);
  } catch (error) {
    console.error("Error fetching user reports:", error);
    res.status(500).json({ message: "Internal Server Error" });
  }
});

//Endpoint to get reports for userdashbaord only
app.get("/reports", async (req, res) => {
  try {
    const collection =db.collection("reports")
    const reports =await collection.find({}).sort({ createdAt: -1 }).toArray()
    res.json(reports);
  } catch (error) {
    console.error("Error fetching reports:",error)
    res.status(500).json({message: "Internal Server Error"})
  }
})

// getting reports for special users
app.get("/municipality/reports", async (req, res) => {
    try {
      if ( req.user.role !== "municipality" && req.user.role !== "superAdmin") {
        return res.status(403).json({message: "Access Denied"})
      }
    const collection = db.collection("reports");
    const reports = await collection.find({}).sort({ createdAt: -1 }).toArray();
      res.json(reports);
    } catch (error) {
      console.error("Error fetching reports:",error)
      res.status(500).json({message: "Internal Server Error"})
    }
})

app.put( "/reports/:id/status",async (req, res) => {
  try {
    //only municipality and Super Admin can update report status
    if ( req.user.role !== "municipality" && req.user.role !== "superAdmin") {
      return res.status(403).json({message: "Access Denied"})
    }
    const { id } = req.params;
    const { status } = req.body;
    if (!status) {
      return res.status(400).json({message: "Status is required"});
    }
    const allowedStatuses = ["Pending","In Progress","Resolved"]
    if (!allowedStatuses.includes(status)) {
      return res.status(400).json({message: "Invalid status"})
    }
    const collection =db.collection("reports");
    const result = await collection.updateOne({_id: new ObjectId(id)},{$set: { status: status, updatedAt: new Date()}})
    if (result.matchedCount === 0) {
      return res.status(404).json({message: "Report not found"});
    }
    res.json({message:"Report status updated successfully",status: status
    })
  } catch (error) {
    console.error("Error updating report status:",error)
    res.status(500).json({message: "Internal Server Error"})
  }}
)

//Endpoint to get geocode data from OpenStreetMap Nominatim API
app.get("/geocode", async (req, res) => {
  try {
    const { address } = req.query
    if (!address) {
      return res.status(400).json({ message: "Address is required" });
    }
    const response = await nominatimSearch({ q: address, format: "json" })
    if (response.data.length === 0) {
      return res.status(404).json({ message: "Location not found" })
    }
    const place = response.data[0]
    res.json({ latitude: place.lat, longitude: place.lon, name: place.display_name})
    console.log("hiii openstreetmap is in use");
  } catch (error) {
    console.error("Error fetching geocode data:", error);
    res.status(500).json({ message: "Internal Server Error" });
  }
})

const suggestionCache = new Map();               // "zoo lake" -> { at, data }
const CACHE_MS = 10 * 60 * 1000;                 // keep answers for 10 minutes
let nextNominatimSlot = 0;

async function nominatimSearch(params) {
  const now = Date.now();
  const wait = Math.max(0, nextNominatimSlot - now);
  nextNominatimSlot = now + wait + 1100;         // reserve our turn (1.1s apart)
  if (wait > 0) {
    await new Promise((resolve) => setTimeout(resolve, wait));
  }
  return axios.get("https://nominatim.openstreetmap.org/search", {
    params,
    timeout: 8000,
    headers: { "User-Agent": "pothole-detection-app (mutafransheska45@gmail.com)" }
  });
}

app.get("/geocode/suggestions", async (req, res) => {
  try {
    const address = String(req.query.address || "").trim();
    if (!address) {
      return res.status(400).json({ message: "Address is required" });
    }
    const key = address.toLowerCase();
    const cached = suggestionCache.get(key);
    if (cached && Date.now() - cached.at < CACHE_MS) {
      return res.json(cached.data);
    }
    const response = await nominatimSearch({ q: address, format: "json", limit: 5 });
    const suggestions = response.data.map((place) => ({
      name: place.display_name,
      latitude: place.lat,
      longitude: place.lon
    }));
    if (suggestionCache.size > 500) suggestionCache.clear();   // keep memory small
    suggestionCache.set(key, { at: Date.now(), data: suggestions });
    res.json(suggestions);
  } catch (error) {
    // log the status only (not the whole HTML error page)
    console.error("Error getting location suggestions:", error.response?.status || error.message);
    res.status(503).json({ message: "Location search is busy, please try again in a moment" });
  }
});

if (require.main === module) {
  app.listen(PORT, async () => {
    await connectToDatabase();
    console.log(`Server is running on port ${PORT}`);
  });
}

module.exports = { app, setDb };
