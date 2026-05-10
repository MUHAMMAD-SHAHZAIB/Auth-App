import dotenv from "dotenv";
import connectDB from "./db/index.js";
import app from "./app.js";

dotenv.config({
  path: "./.env",
});

const startServer = async () => {
  try {
    // Database connect
    await connectDB();

    // Server start
    app.listen(process.env.PORT || 8000, () => {
      console.log(`⚙️ Server is running at port : ${process.env.PORT || 8000}`);
    });
  } catch (error) {
    console.log("❌ MONGO db connection failed !!!", error);
  }
};

startServer();
