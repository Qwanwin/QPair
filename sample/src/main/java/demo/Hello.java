package demo;

public final class Hello {
  private Hello() {}

  public static void main(String[] args) {
    String who = args.length > 0 ? args[0] : "world";
    System.out.println("Hello from packed QPair, " + who + "!");
  }
}
