import java.io.FileInputStream;

FileInputStream file = new FileInputStream("data.txt");
byte[] data = new byte[file.available()];
file.read(data);

// Missing file.close()
